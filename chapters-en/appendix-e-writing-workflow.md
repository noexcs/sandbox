# Appendix E: The Chapter-by-Chapter AI Agent Writing Workflow and Quality Acceptance Guide

> This appendix is both a **methodology document** and a record of the **actual production process** behind *Sandbox System Design and Implementation*: one lead orchestrator agent leading a team of chapter-author sub-agents, completing the book in batches inside a shared workspace. It earns a place as an appendix because "how to reliably produce a publication-grade technical book through AI collaboration" is itself part of AI engineering — and it cross-validates this book's subject (running agents safely with sandboxes).

## E.1 Why a Workflow Instead of "Have the Model Write the Whole Book at Once"

Single-session long-form output has three stable failure modes:

1. **Tail-end shrinkage**: when a single generation must produce hundreds of thousands of words, the details and lab code of later chapters get systematically short-changed (the attention budget is spread too thin).
2. **Context overflow and drift**: terminology, measurement conventions, and back-references gradually go inconsistent over a long context.
3. **Delivery without verification**: a model will not, on its own, compile and run every Lab listing in a real environment.

The countermeasure is to refactor "write a book" into a **pipeline**: lock the shared contracts → generate chapters in parallel → verify code by independent execution → cross-review part by part. This book was produced exactly that way.

## E.2 The Reference Pipeline (as actually used for this book)

```d2
direction: down

A: Lead orchestrator agent\nbuild repo skeleton {
  shape: rectangle
}

B: Write shared contracts\nguide/glossary/overview

C: Dispatch chapter-writing\nsub-agents in batches

D: Per-chapter\nself-check gate {
  shape: diamond
}

E: Write appendices +\nREADME table of contents

F: Book-wide consistency review

G: Code and labs\nverified by execution

H: Locate chapter,\nrework {
  style.stroke: "#DC2626"
  style.stroke-width: 2
}

I: Finalize {
  shape: rectangle
}

A -> B
B -> C
C -> D
D -> C: fails check
D -> E: passes
E -> F
F -> G
G -> H: reproduction failed
H -> G
G -> I: all green
```

### Phase 1: Locking the upstream context (one-off, and the most critical step)

Before generating any body text, freeze the "contracts" into three files in the repository, making them the **mandatory pre-reading** for every sub-agent:

| File | Content | Purpose |
| :--- | :--- | :--- |
| `docs/WRITING_GUIDE.md` | The seven-section chapter structure, technical-depth red lines, rules for code/diagrams/terminology/length, and the submission self-check checklist | Keeps the format uniform and rejects empty padding |
| `docs/GLOSSARY.md` | The single canonical Chinese–English mapping for every term | Prevents synonym drift — one rendering per concept (sandbox, never an alternate spelling; escape, not jailbreak) |
| `docs/BOOK_OVERVIEW.md` | The three threads plus a per-chapter "primary domain" ownership table | Prevents duplicated coverage and gaps; each chapter goes deep only on its own primary domain and touches others' with one sentence plus a link |

> Rule of thumb: the "primary domain" assignments are the **decisive move against duplication**. Unless you explicitly declare "Namespace details belong to chapter 3", both chapter 6 (containers) and chapter 7 (gVisor) will each re-explain `clone(2)` from scratch.

### Phase 2: Parallel generation, by chapter / by section

- **One writer, one file owner per chapter**: the parallel writers' files never intersect, eliminating write conflicts; cross-chapter coordination goes through the orchestrator, never by editing each other's files directly.
- **Self-contained task briefs**: every sub-task is injected with "the book overview + the writing spec + that chapter's outline subsections + the 'chapter summary' takeaways of preceding chapters"; a sub-agent never assumes it can see the conversation history.
- **Section-level generation strategy**: when one chapter is too long, use two outline subsections as one generation unit to avoid tail-end shrinkage inside the chapter itself. For this book's heavy chapters (9, 17, 19), the length cap was relaxed and a higher code share allowed.
- **Outline-driven, not free-form**: subsection headings align with the outline; merging or fine-tuning titles is allowed but dropping a subsection is not, keeping the "chapter-by-chapter fill-in" consistent with the master outline.

### Phase 3: Independent execution verification of code and experiments

This is where an AI writing a technical book can most easily **cut corners**, so it must be a stage of its own:

1. Hand every chapter's Lab code to a **verification agent that has an execution environment**, compiling and running it in real Linux/container/VM setups.
2. Only count commands, expected outputs, and version requirements that are **100% reproducible**; anything not reproducible is marked `[INFERENCE]` or downgraded to "illustrative sketch" — pseudo-code must never masquerade as a runnable program.
3. When a prerequisite cannot be met locally (a TEE on a specific CPU, or Firecracker's need for `/dev/kvm`), honestly state the environment requirement and offer a "hardware-free alternative verification path" instead of deleting the experiment and pretending it passed.

> This book was written on an Apple Silicon development machine, and some Linux/kernel/virtualization Labs could not run on it. The honesty principle demands: run what you can and paste the real output; where you cannot run it, spell out exactly what environment is required — and never assert "already run".

### Phase 4: Part-level cross-review (red-team / reviewer agents)

After each Part is finished, spawn an **independent** reviewer agent (never the original author) to check four things:

- **Factuality**: any invented kernel parameters / CVE IDs / benchmark numbers? Are the numbers given with their measurement basis and preconditions?
- **Consistency**: does any term conflict with `GLOSSARY.md`? Do the target chapters of cross-references exist, and is the direction (see / for details see) correct?
- **Completeness**: are key boundary conditions and failure modes missing? Do security chapters only explain "how to defend" without "how to break"?
- **Depth uniformity**: has any chapter degraded into a list of concepts (compared against the book-wide depth baseline)?

Review findings flow back into Phases 2/3 as "actionable rework items" until that part is all green.

## E.3 Quality Acceptance Checklist (the orchestrator's Definition of Done)

Before sign-off, machine-check plus spot-check every item:

- [ ] **Structure**: every chapter has all seven sections; learning objectives at the top; the summary ends with a bridge sentence to the next chapter.
- [ ] **Diagrams & tables**: ≥1 Mermaid diagram and ≥2 comparison tables per chapter; no ASCII-character art; every Mermaid diagram parses in the renderer.
- [ ] **Terminology**: each core term's first occurrence is the Chinese term followed by "(English, abbreviation)"; no second rendering of any term anywhere in the book.
- [ ] **Code**: language tags present everywhere; runnable code carries environment requirements + expected output; pseudo-code is explicitly labeled.
- [ ] **Facts**: spot-check that every CVE / paper / specification ID traces back to a source; no invented benchmarks; numbers carry their measurement basis.
- [ ] **Links**: the man sections, specifications, and repositories cited in Appendices B/D actually exist.
- [ ] **De-padding**: no large passages duplicated across chapters; no marketing tone; every paragraph conveys new information.
- [ ] **AI tells**: no filler sentences of the "it is worth noting that" / "in summary" variety; no tautological word-count padding.

## E.4 Prompt Skeletons (reusable as-is)

The minimal task-brief skeleton for a chapter author:

```text
# Role
You are the author of chapter N of "Sandbox System Design and Implementation",
a systems-security writer, writing in Chinese.

# Must read (read fully first; follow every item)
docs/WRITING_GUIDE.md, docs/GLOSSARY.md, docs/BOOK_OVERVIEW.md

# Goal
Write chapters/chNN-slug.md, covering every outline subsection of chapter N
(headings may be merged; no subsection may be dropped).

# Constraints
- Go deep only on this chapter's "primary domain" (see the ownership table in BOOK_OVERVIEW);
  for another chapter's domain, one sentence + a link.
- Lab code comes with environment requirements and expected output; if you cannot run it,
  honestly state the environment prerequisite.
- CVEs and numbers must be traceable; never invent.
- Before submitting, run the WRITING_GUIDE §9 self-check and fix what it finds.

# Delivery report
File path, Chinese word count, counts of Mermaid blocks/tables/code blocks,
and issues found and fixed during the self-check.
```

The core checking section of the task brief for a reviewer:

```text
# Read-only review; do not edit files; produce a "rework item list"
Check one by one: 1) fabricated facts (CVEs/kernel parameters/benchmarks)
2) terms conflicting with GLOSSARY 3) cross-reference validity and direction
4) missing boundary conditions / failure modes 5) degraded depth.
For each item: location (chapter/section) + problem + suggested fix + severity.
```

## E.5 Cost and Scheduling Lessons

- **Parallelism and batching**: dispatch in part-sized batches (e.g., 5–6 chapters per batch) in parallel, and serialize between parts so each batch can be injected with the "previous part's summaries" — balancing throughput against coherence.
- **Front-load the heavy chapters**: dispatch the hardest capstone chapters (the selection framework, chapter 17; the end-to-end build, chapter 19) in the same batch as — or just after — their prerequisites, so they can cite mechanism chapters already finalized.
- **A single integrator**: the book-wide README, appendices, and cross-link patches are done **solo and serially** by the orchestrator, so multiple agents never concurrently edit the same index file.
- **Verification-first, CI-style thinking**: "does the Lab code run" should sit at the same priority as red-team acceptance — surface non-reproducible problems early instead of saving them up for the end.

## E.6 Applying the Method to Its Own Subject

The pipeline itself is an instance of this book's thesis: the orchestrator gives each sub-agent **minimal context + explicit boundaries (file ownership, read-only review, no editing others' files)** — the sandbox world's "least privilege + blast-radius control + centralized observation from outside the sandbox". Writing a book about safe agent execution *with* agents means the collaboration discipline is isomorphic to the engineering principles under discussion — a coincidence, and also the belief this book wants to convey: **constrain boundaries rather than predict behavior; observe centrally rather than trust the interior**.
