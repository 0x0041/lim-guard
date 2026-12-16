# The bot, pairing and file delivery

## Connecting the bot to a platform

1. **The secret only in a file.** The token appears neither in a command, nor in the output, nor in
   memory. If it is stored elsewhere — extract it with a script that writes the Hermes secret file
   (mode `0600`) directly, printing only "written" to the outside. Before a change to the secret file
   — a copy with a date stamp; after — a check over the logs, the notes and the memory store with a
   regex that prints a single match count.
2. **The policy before the connection.** `gateway.platforms.<platform>.dm_policy: pairing`,
   `group_policy: disabled`: who is admitted is decided by pairing, groups are closed.
   `hermes config set gateway.platforms.<platform>.*` may hit the terminal timeout and still apply —
   check by reading the config and the gateway line in the journal ("Connected … (polling mode)"):
   the platform is picked up without a gateway restart.
3. **Pairing.** The owner writes to the bot, receives a code and names it to the agent;
   `hermes pairing approve <platform> <ID>` is run by the owner — the command is closed to the agent
   by the guard and the deny list. The check — `hermes pairing list`: exactly that person is
   admitted.

## Delivering files to the owner

- From a session — directly through the Bot API: a script in a temporary folder
  (`$HERMES_HOME/cache/scratch/`) reads the token from the secret file, not from an argument, and
  goes out through the network. Do not put it into the skill library: the security check blocks files
  that read a secret and go out through the network.
- The cover is a short message (in Telegram no longer than 4096 characters; about one and a half
  thousand is enough): which reports went, what to read first, which decisions are waiting. Then
  every input document as a separate file and an archive of the folder.
- Compare `ok` and the sizes with the files on disk. `ok: true` is acceptance by the server, not the
  display on the device. A discrepancy in the cover's numbers — by a short correction, without a
  second mailing.
- Delivery from outside the application is independent proof that the owner can be reached; the
  reports themselves are read in the storage.
