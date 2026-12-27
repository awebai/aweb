# What this start tells Claude, on a new conversation, a continued one and one that was made short: an update moves
# the client, and a command with a variable in it matches none of the commands that run without a question
# (lib/unasked.mjs).
[ -n "$AWEB_STANDING_CLIENT" ] || exit 0
cat <<END
Your aweb client is $AWEB_STANDING_CLIENT
Where a text writes "\$AWEB_STANDING_CLIENT", write that path instead, in plain letters, at the very beginning of the command: one command by itself, with no variable, pipe or redirection. Your mail and chat then run without a question. Written otherwise, a command stops and waits for a person, and nobody may be there.
Write the text of a message with your file tool to a new file in $OATS_INSTANCE_HOME/.aweb-messages/ and give it with --body-file.
END
