"""RedactGate MCP server — a privacy airlock for AI agents.

New in the Agent Stack 48 hackathon (2026-12-12/13). It reuses the existing RedactGate
detection packs, desktop rule-based NER and the AES-256-GCM reversible vault, and exposes
them to any MCP client (Claude, Cursor, Gemini CLI, custom agents) as tools.
"""

__version__ = "0.1.0"
