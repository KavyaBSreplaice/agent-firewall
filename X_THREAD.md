1/
AI agents run commands on your laptop. One prompt injection and it's `rm -rf ~` or your `.env` on someone's server.

So I built agent-firewall: it checks every command Claude Code runs before it runs. 🛡️

[demo video: injection attempts getting blocked]

2/
It blocks:
• deletes/writes outside your project (even via ../ and symlinks)
• reading .env, ~/.ssh, ~/.aws, keys
• network calls to unknown hosts
• anything it can't parse ($(), eval, bash -c): when in doubt, block

3/
The fun part: the path rules are also written in Rattle, Anthropic's new language where code ships with a machine-checked proof.

The proof says: may_write returns true EXACTLY when the normalised path is inside your project. No ../ trick exists.

4/
Being honest about what's NOT proven: the shell parser, symlinks, and Rattle itself is a research preview.
So this is "core rules proven", not "unbreakable".

5/
It even blocked me while I was building it 😅 (my own heredoc command)

Install in 2 lines, MIT, open source:
[repo link in reply]
