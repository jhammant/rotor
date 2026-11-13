# Security

rotor handles live credentials, so security reports are very welcome.

**Please don't open a public issue for a vulnerability.** Use GitHub's private reporting instead: the repository's
**Security** tab → **Report a vulnerability**. Include what an attacker needs (access, inputs, timing) and what they
get. You'll get a reply within a few days.

In scope: anything that could leak a secret value (to output, logs, files, process arguments, the network or another
account), write a secret somewhere it wasn't meant to go, run commands on a host beyond what rotor is configured to
do, or retire an old value while a copy still depends on it.

The design and its trust boundaries are described under "Security model" in the README.
