# Standalone SSH exec checks

Run with `python -m pytest -q tests/test_ssh_exec.py`. Paramiko uses a local
socket pair and synthetic credentials. The identity case uses the template
bundle directly. The model-path case uses a MOCK provider callback. No model
service or external SSH target is contacted. The JUnit file omits the local
machine hostname.
