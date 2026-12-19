## Fixed

- **`aweb retire` removes an agent whose spawn failed.** It refused the home
  as no agent of the organisation (`E_HOME_MISMATCH`), because a spawn that
  fails part way had not written whose it was. Its retire hooks also see the
  teams and workspace the spawn's did.
- **Status no longer shows `branch ?`** for an agent whose work is a directory.
