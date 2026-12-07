# SPEC-Driven Development 约束文档
- 参考 Notion Page ID: 37d0ec7a4b9280bd8c84c922f57f6d3e

# 全局研发环境与行为准则
- 参考 Notion Page ID: 37d0ec7a4b928005aee8d863af5b2518

# 开源车联网研发与行为准则
- 参考 Notion Page ID: 37d0ec7a4b92802d8915c7c310e24486

# 当前项目需求文档
- 参考 Notion Page ID: 4120ec7a4b9280de9424c702eb77b23d
- 变更记录 Notion Page ID: 4120ec7a4b92801bb24cc84ecbadab4d

# 当前项目设计文档
- 参考 Notion Page ID: 4120ec7a4b92806ab881def97399c817
- 变更记录 Notion Page ID: 4120ec7a4b9280ca904ce705787e5d9c

# 当前项目系统架构文档
- 参考 Notion Page ID: 4120ec7a4b92807b8229f8d3a77b81d5

# 当前项目功能架构文档
- 参考 Notion Page ID: 4120ec7a4b9280f69df4f0ecb473ac7a

# 当前项目数据库文档
- 参考 Notion Page ID: 4120ec7a4b9280ae8ec6c9a8740ff894

# 当前项目错误码文档
- 参考 Notion Page ID: 42f0ec7a4b92809d9810c0d89a4b1084

# graphify

This project has a graphify knowledge graph at graphify-out/.

Rules:
- Before answering architecture or codebase questions, read graphify-out/GRAPH_REPORT.md for god nodes and community structure
- If graphify-out/wiki/index.md exists, navigate it instead of reading raw files
- For cross-module "how does X relate to Y" questions, prefer `graphify query "<question>"`, `graphify path "<A>" "<B>"`, or `graphify explain "<concept>"` over grep — these traverse the graph's EXTRACTED + INFERRED edges instead of scanning files
- After modifying code files in this session, run `graphify update .` to keep the graph current (AST-only, no API cost)
