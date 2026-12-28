import { chromium } from 'playwright'
import { spawn } from 'node:child_process'
import fs from 'node:fs'
import path from 'node:path'

const OUT_DIR = path.resolve('qa_screenshots')
const PAGES_TO_CHECK = [
  { name: 'home', path: '/' },
  { name: 'ch01', path: '/chapters/ch01-nature-of-sandbox' },
  { name: 'ch07', path: '/chapters/ch07-gvisor-userspace-kernel' },
  { name: 'ch09', path: '/chapters/ch09-microvm-firecracker-kata' },
]

fs.mkdirSync(OUT_DIR, { recursive: true })

const server = spawn('npx', ['vitepress', 'preview', 'docs', '--port', '4173'], {
  stdio: 'ignore',
})

await new Promise((r) => setTimeout(r, 2500))

try {
  const browser = await chromium.launch()
  const context = await browser.newContext({ viewport: { width: 1440, height: 900 } })
  const page = await context.newPage()

  for (const item of PAGES_TO_CHECK) {
    const url = `http://localhost:4173${item.path}`

    await page.setViewportSize({ width: 1440, height: 900 })
    await page.goto(url, { waitUntil: 'networkidle' })
    await page.evaluate(() => document.documentElement.classList.remove('dark'))
    await page.screenshot({ path: path.join(OUT_DIR, `${item.name}-desktop-light.png`), fullPage: true })

    await page.evaluate(() => document.documentElement.classList.add('dark'))
    await page.waitForTimeout(200)
    await page.screenshot({ path: path.join(OUT_DIR, `${item.name}-desktop-dark.png`), fullPage: true })

    await page.setViewportSize({ width: 390, height: 844 })
    await page.evaluate(() => document.documentElement.classList.remove('dark'))
    await page.waitForTimeout(200)
    await page.screenshot({ path: path.join(OUT_DIR, `${item.name}-mobile-light.png`), fullPage: true })
  }

  await browser.close()
  console.log(`[OK] QA screenshots saved to: ${OUT_DIR}`)
} finally {
  server.kill()
}
