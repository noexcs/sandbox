---
layout: home

hero:
  name: 沙箱系统设计与实现
  text: 从操作系统原语到 AI Agent 安全执行环境
  tagline: 一部系统拆解进程隔离、容器、用户态内核、MicroVM、WebAssembly 与 AI Agent 生产级安全架构的工程专著。
  actions:
    - theme: brand
      text: 开始阅读
      link: /preface
    - theme: alt
      text: 浏览第 1 章
      link: /chapters/ch01-nature-of-sandbox

features:
  - title: 第一至二篇 · 理论与操作系统原语
    details: 深入莱斯定理、POLA、困惑的代理人问题，剖析 Linux Namespaces、Cgroups v2、seccomp、Landlock 与跨平台本地沙箱。
    link: /chapters/ch01-nature-of-sandbox
  - title: 第三至四篇 · 容器、用户态内核与 MicroVM
    details: 拆解 OCI 容器边界真相、gVisor Sentry/Gofer 架构、KVM/VirtIO、Firecracker 快照极速恢复与机密计算 TEE。
    link: /chapters/ch06-oci-container-hardening
  - title: 第五至六篇 · Wasm、浏览器与核心子系统
    details: 剖析 Chromium 沙箱、V8 Isolates、WASI Component Model，以及写时复制存储、出站零信任代理与凭证零暴露设计。
    link: /chapters/ch11-sfi-chromium-sandbox
  - title: 第七至八篇 · AI Agent 实战与攻防复盘
    details: 构建可观测与可证明的 Agent 沙箱架构，从零手写 Mini-Sandbox，复盘真实逃逸链并展望 CHERI 与形式化验证。
    link: /chapters/ch17-agent-sandbox-architecture
---
