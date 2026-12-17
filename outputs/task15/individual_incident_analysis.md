# Individual incident analysis (Task 15)

Contributions are exact logit terms relative to the training average (coefficient x (feature value - training mean)) of the logistic-regression models; probabilities are out-of-fold. These are associations learned from 395 archive records, not causes.

### 2025-10-30-anthropic-claude-que-ren-cun
- Title: Anthropic confirms a prompt-injection flaw in Claude
- Attack labels: IPI | archive severity: **medium** | confirmed harm in archive: **False**
- Model severity: **medium** (confidence 0.49, margin 0.11, entropy 0.77); drivers: `attack=IPI` (+0.70), `attack=GOV` (+0.16), `attack=SUPPLY` (+0.15), `region_includes_global` (+0.06)
- Model P(harm) = **0.12**; pushes towards harm: `attack=GOV` (+0.40), `attack=SANDBOX` (+0.10), `n_attack_labels` (+0.10), `attack=MCP` (+0.05); pushes against: `attack=IPI` (-0.74), `region_includes_global` (-0.20), `attack=CRED` (-0.20)
- Risk: S=50, H=12, E=72, A=90  ->  **R = 47.1 (MEDIUM)**; human review flag: no

### 2026-08-05-aws-transform-mcp
- Title: AWS Transform MCP arbitrary file write
- Attack labels: MCP | archive severity: **high** | confirmed harm in archive: **False**
- Model severity: **medium** (confidence 0.44, margin 0.04, entropy 0.81); drivers: `attack=MCP` (+0.81), `attack=GOV` (+0.16), `attack=SUPPLY` (+0.15), `region_includes_global` (+0.06)
- Model P(harm) = **0.16**; pushes towards harm: `attack=GOV` (+0.40), `attack=IPI` (+0.12), `attack=SANDBOX` (+0.10), `n_attack_labels` (+0.10); pushes against: `attack=MCP` (-0.57), `region_includes_global` (-0.20), `attack=CRED` (-0.20)
- Risk: S=75, H=16, E=56, A=95  ->  **R = 55.6 (MEDIUM)**; human review flag: no

### 2025-12-30-chrome-chatgpt-deepseek
- Title: Chrome extensions steal ChatGPT and DeepSeek conversations
- Attack labels: CRED | archive severity: **high** | confirmed harm in archive: **True**
- Model severity: **high** (confidence 0.63, margin 0.47, entropy 0.74); drivers: `attack=CRED` (+0.27), `attack=GOV` (+0.20), `attack=WEAPON` (+0.08), `conversations` (+0.06)
- Model P(harm) = **0.66**; pushes towards harm: `attack=CRED` (+0.96), `attack=GOV` (+0.40), `attack=IPI` (+0.12), `000` (+0.11); pushes against: `region_includes_global` (-0.20), `attack=SUPPLY` (-0.15), `attack=WEAPON` (-0.10)
- Risk: S=75, H=66, E=80, A=75  ->  **R = 73.3 (HIGH)**; human review flag: no

### 2025-12-01-claude-code-mac-keychain
- Title: Claude Code deletes a Mac home directory, Keychain included
- Attack labels: ROGUE | archive severity: **high** | confirmed harm in archive: **True**
- Model severity: **medium** (confidence 0.39, margin 0.10, entropy 0.91); drivers: `confidence_ord` (+0.19), `attack=GOV` (+0.16), `attack=SUPPLY` (+0.15), `region_includes_global` (+0.06)
- Model P(harm) = **0.74**; pushes towards harm: `attack=ROGUE` (+1.17), `attack=GOV` (+0.40), `confidence_ord` (+0.24), `attack=IPI` (+0.12); pushes against: `region_includes_global` (-0.20), `attack=CRED` (-0.20), `attack=SUPPLY` (-0.15)
- Risk: S=75, H=74, E=80, A=100  ->  **R = 78.3 (HIGH)**; human review flag: YES

### 2026-06-18-clickfix-claude-ai-e-yi-guang
- Title: ClickFix malvertising abuses claude.ai shared conversations
- Attack labels: SUPPLY | archive severity: **high** | confirmed harm in archive: **True**
- Model severity: **high** (confidence 0.48, margin 0.15, entropy 0.84); drivers: `attack=SUPPLY` (+0.24), `attack=GOV` (+0.20), `attack=WEAPON` (+0.08), `shared` (+0.06)
- Model P(harm) = **0.54**; pushes towards harm: `attack=SUPPLY` (+1.34), `attack=GOV` (+0.40), `attack=IPI` (+0.12), `attack=SANDBOX` (+0.10); pushes against: `region_includes_global` (-0.20), `attack=CRED` (-0.20), `attack=WEAPON` (-0.10)
- Risk: S=75, H=54, E=100, A=80  ->  **R = 74.2 (HIGH)**; human review flag: YES
