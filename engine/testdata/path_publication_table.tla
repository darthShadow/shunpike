---------------------- MODULE path_publication_table ----------------------
\* Written by engine/path_formal_test.go from the code:
\*   go test ./engine -run '^TestPathPublicationTable$' -update-path_publication-table
\* <<push, had a record, it was live, same address and key, peer eligible, record, pong time, epoch advanced>>
WriteRows == {
  <<"pong", FALSE, FALSE, FALSE, FALSE, "kept", "none", FALSE>>,
  <<"pong", FALSE, FALSE, FALSE, TRUE, "stored", "new", TRUE>>,
  <<"pong", TRUE, FALSE, FALSE, FALSE, "kept", "none", FALSE>>,
  <<"pong", TRUE, FALSE, FALSE, TRUE, "stored", "new", TRUE>>,
  <<"pong", TRUE, FALSE, TRUE, FALSE, "kept", "none", FALSE>>,
  <<"pong", TRUE, FALSE, TRUE, TRUE, "stored", "new", TRUE>>,
  <<"pong", TRUE, TRUE, FALSE, FALSE, "kept", "none", FALSE>>,
  <<"pong", TRUE, TRUE, FALSE, TRUE, "stored", "new", TRUE>>,
  <<"pong", TRUE, TRUE, TRUE, TRUE, "stored", "new", FALSE>>,
  <<"progress", FALSE, FALSE, FALSE, FALSE, "kept", "none", FALSE>>,
  <<"progress", FALSE, FALSE, FALSE, TRUE, "stored", "new", TRUE>>,
  <<"progress", TRUE, FALSE, FALSE, FALSE, "kept", "none", FALSE>>,
  <<"progress", TRUE, FALSE, FALSE, TRUE, "stored", "new", TRUE>>,
  <<"progress", TRUE, FALSE, TRUE, FALSE, "kept", "none", FALSE>>,
  <<"progress", TRUE, FALSE, TRUE, TRUE, "stored", "old", TRUE>>,
  <<"progress", TRUE, TRUE, FALSE, FALSE, "kept", "none", FALSE>>,
  <<"progress", TRUE, TRUE, FALSE, TRUE, "stored", "new", TRUE>>,
  <<"progress", TRUE, TRUE, TRUE, TRUE, "stored", "old", FALSE>>,
  <<"hold", FALSE, FALSE, FALSE, FALSE, "kept", "none", FALSE>>,
  <<"hold", FALSE, FALSE, FALSE, TRUE, "kept", "none", FALSE>>,
  <<"hold", TRUE, FALSE, FALSE, FALSE, "kept", "none", FALSE>>,
  <<"hold", TRUE, FALSE, FALSE, TRUE, "kept", "none", FALSE>>,
  <<"hold", TRUE, FALSE, TRUE, FALSE, "kept", "none", FALSE>>,
  <<"hold", TRUE, FALSE, TRUE, TRUE, "kept", "none", FALSE>>,
  <<"hold", TRUE, TRUE, FALSE, FALSE, "kept", "none", FALSE>>,
  <<"hold", TRUE, TRUE, FALSE, TRUE, "kept", "none", FALSE>>,
  <<"hold", TRUE, TRUE, TRUE, TRUE, "kept", "none", FALSE>>,
  <<"clear", FALSE, FALSE, FALSE, TRUE, "kept", "none", FALSE>>,
  <<"clear", TRUE, FALSE, FALSE, TRUE, "removed", "none", TRUE>>,
  <<"clear", TRUE, TRUE, FALSE, TRUE, "removed", "none", TRUE>>
}

\* <<live direct path, pong time not before the call, peer's confirmation, ready>>
ReadyRows == {
  <<FALSE, FALSE, FALSE, FALSE>>,
  <<FALSE, FALSE, TRUE, FALSE>>,
  <<FALSE, TRUE, FALSE, FALSE>>,
  <<FALSE, TRUE, TRUE, FALSE>>,
  <<TRUE, FALSE, FALSE, FALSE>>,
  <<TRUE, FALSE, TRUE, FALSE>>,
  <<TRUE, TRUE, FALSE, FALSE>>,
  <<TRUE, TRUE, TRUE, TRUE>>
}
=============================================================================
