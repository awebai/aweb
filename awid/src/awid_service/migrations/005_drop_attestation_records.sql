-- The team custodian, member custody and member person records are gone: who
-- holds a person's key is read from their address (identity_custody), and a
-- caller is a person when their certificate's did:aw is a registered human ID
-- (docs/app-manifest.md, docs/page-actions.md). The team-server record stays.
DROP TABLE {{tables.member_custody}};
DROP TABLE {{tables.member_person}};
DROP TABLE {{tables.team_custodians}};
