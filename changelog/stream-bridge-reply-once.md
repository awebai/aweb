- The stream bridge sends a turn's reply under one message ID in every try, so a
  reply whose outcome was unknown never comes twice, and it sends no half answer
  after a turn that ended in an error.
