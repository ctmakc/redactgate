
## Desktop anonymizer (Nov 2026) — same identity, offline app window
Locked: Redaction Field tokens unchanged; the **vault (night) theme is the default**, vellum is the toggle
(the owner works dark). Fonts are bundled locally (`app/desktop/ui/fonts`, Geist Sans/Mono variable,
Cyrillic covered) — the app loads nothing from the network.
- **Custody split** is the layout primitive, repeated on every working screen: left = *on this computer*
  (real values on a carbon rule) → dashed perimeter «далі — лише мітки» → right = *what goes to the AI*
  (labels as seal chips «Фізособа-1»). Anonymize preview, restore preview and the unlock note all use it.
- Label chip = the atom, now human-readable (`Фізособа-1`), mono, seal-cyan number.
- Project rail on the left (cases), ledger tables for labels/journal, stamps for categories (toggle stamps).
- Motion: the carbon bar sweeps over a value and leaves the label (clip-path 520 ms) on preview reveal;
  chips seal with a 70 ms stagger; restored values get a seal underline that draws in. Reduced motion = end state.

## MCP live demo (Agent Stack 48, 12.12.2026) — «AIRLOCK WIRE-TAP»
Same product identity (Geist Sans/Mono, seal-cyan = sealed placeholder), new page for agents and judges.
- Background: graphite `#0F1417` taken from the hero photo (steel airlock door, client files, redaction sheet), panels `#151C20`, rules `#25313A`; ink `#D9E1E4`, muted `#8B9AA1`.
- Accents: seal-cyan `#4FB3BC` only for placeholders and "sealed" states; signal `#E5603F` only for raw values that crossed the wire.
- Signature: the **wire tap** — a panel that prints the exact request body the agent sent to Gemini, placeholders lit cyan, with a counter "raw values on the wire". The page argues with real bytes, not illustrations.
- Layout primitive: ruled rows, asymmetric 5/7 split "your machine | the wire", repeated for the run, the numbers and the playground.
- Motion: hero photo settles (scale 1.06→1) while headline lines unmask; event rows print in with a left-to-right clip (220 ms, expo-out); counters roll. `prefers-reduced-motion` = end state.
