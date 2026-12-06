# Local realism capture

Both runs used the same template-generated persona bundle and fixed clock. The captured output describes a simulated Linux shell. No model was configured.

- Baseline SHA 811b66a77b74a9e513559c03ae3213b8cfd3126b
- After source finish/a-realism working tree based on 811b66a77b74a9e513559c03ae3213b8cfd3126b
- Model none
- Bundle content hash e055b4de516056f548e358ada5decad9c3e09c2a2029127d9327ffeb3f8dea08
- Validator version p3.1
- Fixed runtime epoch 1796571490
- Command line: Python direct dispatcher driver. It generates a web bundle with seed 71 and username demo, then calls dispatch once per command listed in the JSONL. The baseline imports from the archived SHA. Both sessions use in-memory SQLite and no provider callback.

The Ubuntu reference uses the installed Ubuntu-22.04 WSL distribution. For each recorded utility command, the runner calls \`wsl.exe -d Ubuntu-22.04 --exec bash --noprofile --norc -c <command>\` and compares stdout after trimming terminal line endings. See [reference comparisons](ubuntu_reference.jsonl).
