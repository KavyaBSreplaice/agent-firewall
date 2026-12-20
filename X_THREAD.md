<!-- Post ONLY after the Rattle proofs pass and the video is re-recorded with the Rattle core. -->

1/
Your AI agent runs commands on your laptop. One poisoned README and it's `rm -rf ~` or your .env on someone's server.

So I built agent-firewall: a security layer between Claude Code and your computer. One command to install. 🛡️

[video]

2/
Every command, file read, write and web request Claude makes gets checked before it runs. Blocked:
• deletes/writes outside your project (../, ~, symlinks)
• reading .env, ~/.ssh, ~/.aws, keys
• uploads to unknown hosts
• anything it can't parse ($(), eval, bash -c)

3/
The path rules run on Rattle, Anthropic's new language where code ships with a machine-checked proof.

The proof: the core says "allowed" EXACTLY when the path, after resolving every ../ and //, is inside your project.

4/
Honest part: the shell parser isn't proven, and Rattle is a research preview. This is "core rules proven", not "unhackable". Use it as one layer.

5/
It blocked me 4 times while I was building it 😅

Install:
curl -fsSL https://raw.githubusercontent.com/KavyaBSreplaice/agent-firewall/main/install.sh | bash

Repo 👇
