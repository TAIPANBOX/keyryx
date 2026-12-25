#!/usr/bin/env bash
# Each way the witness could stay silent about a file that is gone, or custody
# could answer for a write it did not make, planted one at a time and required
# to fail the named test on an assertion (CLAUDE.md invariants 31 and 45).
# MUTANTS names the ids to run; unset, every one runs.
set -euo pipefail
cd "$(dirname "$0")/.."
exec python3 - <<'PY'
import os, subprocess, sys

W, K, A = "internal/witness/witness.go", "internal/keystore/keystore.go", "internal/api/api.go"
C = "internal/certify/certify.go"
once = "TestADeletedStreamIsReportedTruncatedToNothingOnce"
ckpt = "TestADeletedCheckpointFileIsReportedOnce"
bus = "TestAFindingReachesTheBusThoughTheAlertStreamWasDeleted"
half = "TestAPromotionThatFailsHalfWayNeverLeavesTwoActiveKeys"
revoke = "TestARevocationWhoseWriteFailedIsWrittenByTheNextAsk"
held = "TestADelegatedRevocationThatDidNotWriteHoldsAndIsWrittenByTheNextAsk"
owed = "TestAnUnwrittenDelegatedRevocationIsShownAndWrittenOnUse"
synced = "TestAStatementDirectoryThatCannotBeSyncedIsAFailedWrite"
said = "TestARecordDirectoryThatIsGoneIsSaidOnce"
asked = "TestARevocationNotYetOnDiskIsSaidInTheAnswerAndTheState"
M = [
    ("W1", W, "w.streamGone(t, name, st, cmp.Or(listErr, error(fs.ErrNotExist)))", "_ = cmp.Or(listErr, error(fs.ErrNotExist))", once),
    ("W2", W, "if st.gone || st.bytes == 0 {", "if st.bytes == 0 {", once),
    ("W3", W, "case modeGone:\n\t\t\t\tst.gone = true", "case modeGone:\n\t\t\t\tst.gone = false", once),
    ("W4", W, "if st.gone || st.bytes == 0 {", "if st.gone {", "TestAStreamNeverSeenOrNeverWrittenIsNotReportedGone"),
    ("W5", W, "st.gone = false\n\tmode := \"forward\"", "mode := \"forward\"", "TestAStreamThatComesBackIsHeldToWhatWasSeen"),
    ("W6", W, "w.checkpointGone(t, name, st, err)\n\t\treturn false\n\t}\n\tdefer", "return false\n\t}\n\tdefer", ckpt),
    ("W7", W, "case modeCkptGone:\n\t\t\t\tst.ckptGone = true", "case modeCkptGone:\n\t\t\t\tst.ckptGone = false", ckpt),
    ("W8", W, "st.ckptGone = false\n\t\tt.entries", "t.entries", ckpt),
    ("W9", W, "failed := listErr\n", "failed := error(nil)\n", "TestAnEventsDirectoryGoneOrUnreadableIsNotSilent"),
    ("W10", W, "err != nil || !os.SameFile(now, e.file) {", "false && (err != nil || !os.SameFile(now, e.file)) {", bus),
    ("W11", W, "w.unsent = append(w.unsent, f)\n", "_ = f\n", bus),
    ("W12", W, "t.entries = slices.Insert(t.entries, anew, t.state(name, st, mode))", "_ = anew\n\t\tt.entries = slices.Insert(t.entries, len(t.entries), t.state(name, st, mode))", "TestACheckpointAcceptedInARebaselineReadSurvivesARestart"),
    ("W13", W, "w.unsent = w.unsent[n-MaxUnsent:]", "w.unsent = w.unsent[:n]", "TestFindingsWaitingForTheAlertStreamAreBounded"),
    ("K1", K, "if _, err := s.write(h, rec); err != nil {", "h.rec = rec\n\tif _, err := s.write(h, rec); err != nil {", half),
    # Revocation, both halves of its rule: out of use at once, and written.
    ("K7", K, "h.rec.State, h.rec.Revoked, h.unwritten = Revoked, now, true\n\t\t\tif err := s.flushLocked(name); err != nil {\n", "was := h.rec\n\t\t\th.rec.State, h.rec.Revoked, h.unwritten = Revoked, now, true\n\t\t\tif err := s.flushLocked(name); err != nil {\n\t\t\t\th.rec, h.unwritten = was, false\n", revoke),
    ("K8", K, "h.rec.State, h.rec.Revoked, h.unwritten = Revoked, now, true", "h.rec.State, h.rec.Revoked = Revoked, now", revoke),
    ("K9", K, "if err := s.flushLocked(name); err != nil {\n\t\treturn nil, err", "if err := error(nil); err != nil {\n\t\treturn nil, err", "TestAnUnwrittenRevocationIsWrittenBeforeAnotherKey"),
    ("K10", K, "now int64) error {\n\tif err := s.flushLocked(name); err != nil {", "now int64) error {\n\tif err := error(nil); err != nil {", "TestAPromotionWritesAnUnwrittenRevocationFirst"),
    ("A2", A, "s.revoked(kid) && !s.Announce.Has", "false && s.revoked(kid) && !s.Announce.Has", "TestARevocationThatDidNotWriteIsOutOfTheKeySetAndAnnounced"),
    # The alert stream is opened as the witness's own file, never through a link.
    ("W14", W, "announce.OpenOwn(e.path, os.Geteuid())", "func() (*event.ChainedWriter, os.FileInfo, error) {\n\t\t_ = announce.OpenOwn\n\t\tw, err := event.NewChainedWriter(e.path)\n\t\tif err != nil {\n\t\t\treturn nil, nil, err\n\t\t}\n\t\tinfo, err := os.Stat(e.path)\n\t\treturn w, info, err\n\t}()", "TestAnAlertStreamSwappedForALinkIsNotWrittenThrough"),
    # What an interval found outlives its failure.
    ("W15", W, "failed = errors.Join(failed, w.root(t, tn, total))", "if err := w.root(t, tn, total); err != nil {\n\t\t\treturn nil, err\n\t\t}", "TestAFindingOfAnIntervalThatFailsIsNotLost"),
    ("W16", W, "w.carried = t.entries\n", "w.carried = nil\n", "TestAFindingOfAnIntervalThatFailsIsNotLost"),
    ("W17", W, "w.carried = w.carried[n-MaxPending:]", "w.carried = w.carried[:n]", "TestEntriesWaitingForTheLogAreBounded"),
    # The checkpoint file of a stream that was not read is held to its bytes.
    ("W18", W, "if info.Size() < st.ckptBytes {\n\t\twhy", "if info.Size() < 0 {\n\t\twhy", "TestTheCheckpointFileOfAGoneStreamIsHeldToWhatWasRead"),
    ("W19", W, "why = ckptRewritten", "why = \"\"", "TestTheCheckpointFileOfAGoneStreamIsHeldToWhatWasRead"),
    ("W20", W, "err == nil && !info.Mode().IsRegular()", "err == nil && false && !info.Mode().IsRegular()", "TestTheCheckpointFileOfAGoneStreamIsHeldToWhatWasRead"),
    ("K2", K, "if err := s.replaceLocked(name, now); err != nil {\n\t\t\t\t\treturn Record{}, err\n\t\t\t\t}\n\t\t\t\treturn h.rec, nil", "return h.rec, nil", "TestARevocationWhoseReplacementFailedIsCompletedByTheNextAsk"),
    ("K3", K, "rec.State, rec.Retired = Retired, now", "rec.State, rec.Retired = Active, now", half),
    ("K4", K, "if renamed && os.Remove(", "if false && renamed && os.Remove(", "TestARotationWhoseWriteFailedLeavesNoSecondNextKey"),
    ("K5", K, "if err := syncDir(d); err != nil {", "if err := syncDir(d); false && err != nil {", "TestADirectoryThatCannotBeSyncedIsAFailedWrite"),
    ("K6", K, "[]string{dir, filepath.Dir(dir)}", "[]string{dir}", "TestADirectoryThatCannotBeSyncedIsAFailedWrite"),
    ("A1", A, "if before.State == keystore.Active || s.unreplaced[kid] {", "if before.State == keystore.Active {", "TestARevocationCompletedByASecondAskAnnouncesTheReplacement"),
    # A delegated key's revocation follows the same rule as a held one's.
    ("C1", C, "if err := r.persist(e); err != nil {\n\t\treturn e.st, err", "if err := r.persist(e); err != nil {\n\t\te.revoked, e.unwritten = 0, false\n\t\treturn e.st, err", held),
    ("C2", C, "!e.stateBad && !e.unwritten {", "!e.stateBad {", held),
    ("C3", C, "r.flushLocked()\n\t_, declared", "_, declared", owed),
    ("C4", C, "return errors.Join(syncDir(dir), syncDir(filepath.Dir(dir)), syncDir(filepath.Dir(filepath.Dir(dir))))", "_ = syncDir(dir)\n\treturn nil", synced),
    ("C5", C, "syncDir(dir), syncDir(filepath.Dir(dir)), syncDir(filepath.Dir(filepath.Dir(dir))))", "syncDir(dir))", synced),
    ("A3", A, "revoked != 0 {\n\t\t\tif !s.Announce.Has", "revoked != 0 && false {\n\t\t\tif !s.Announce.Has", "TestADelegatedRevocationThatDidNotWriteIsOutOfTheKeySetAndAnnounced"),
    # What is not on disk is said, and written once the disk works.
    ("A4", A, "alarms = append(alarms, s.Store.Unwritten()...)", "", asked),
    ("A5", A, "if owes(s.Store.Unwritten(), kid) {", "if false && owes(s.Store.Unwritten(), kid) {", asked),
    ("K11", K, "asking again completes it.\n\t\t\t\tif err := s.flushLocked(name); err != nil {", "asking again completes it.\n\t\t\t\tif err := error(nil); err != nil {", "TestARevocationOfANextOrRetiredKeyThatDidNotWriteIsWrittenByTheNextAsk"),
    ("K12", K, "_ = s.flushLocked(name)\n\t\tn := s.nextLocked(name)", "n := s.nextLocked(name)", "TestAnUnwrittenRevocationIsShownAndWrittenOnTheNextUse"),
    ("K13", K, "if err := syncFile(tmp); err != nil {", "if err := error(nil); err != nil {", "TestAFileThatCannotBeSyncedIsAFailedWrite"),
    # A record directory that does not read as it did is said once.
    ("W21", W, "if w.recordsSaid[tn.Name] != \"unreadable\" {", "if true {", said),
    ("W22", W, "if w.recordsSaid[tn.Name] != rootHex {", "if true {", said),
    ("W23", W, "delete(w.recordsSaid, tn.Name)", "_ = differs", said),
    ("W24", W, "st.gone, st.h, st.ckptHash = true, nil, nil", "st.gone, st.ckptHash = true, nil", "TestALargeStreamThatReturnsRewrittenIsReadFromTheStart"),
    ("W25", W, "alertErr := errors.Join(failed, w.alert(t.findings))", "w.alert(t.findings)\n\talertErr := errors.Join(failed)", "TestAnIntervalWhoseAlertWasRefusedAnswersAnError"),
    ("W26", W, "ckptGone := st != nil && st.ckptGone", "ckptGone := false", "TestAGoneCheckpointFileStaysSaidThroughARebaselineAndARestart"),
]
want = os.environ.get("MUTANTS", "").split()
unknown = set(want) - {m[0] for m in M}
run = [m for m in M if not want or m[0] in want]
if unknown or not run:
    sys.exit(f"NOT MEASURED: no mutant named {sorted(unknown)}")

def test(path, name):
    p = subprocess.run(["go", "test", "-count=1", "-timeout", "120s", "-run", f"^{name}$", "-v", "./" + os.path.dirname(path)],
                       capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr

for path, name in sorted({(m[1], m[4]) for m in run}):
    code, out = test(path, name)
    if code != 0 or f"--- PASS: {name}" not in out:
        sys.exit(f"NOT MEASURED: {name} does not pass on the unchanged tree\n{out[-2000:]}")

failed = 0
for mid, path, old, new, name in run:
    src = open(path, encoding="utf-8").read()
    if src.count(old) != 1:
        sys.exit(f"STALE: {mid}: its text stands {src.count(old)} times in {path}")
    try:
        open(path, "w", encoding="utf-8").write(src.replace(old, new))
        code, out = test(path, name)
    finally:
        open(path, "w", encoding="utf-8").write(src)
    if code != 0 and f"--- FAIL: {name}" in out and "panic:" not in out:
        print(f"killed   {mid} by {name}")
    else:
        failed += 1
        print(f"SURVIVED {mid} ({name})\n{out[-1500:]}")
print(f"{len(run) - failed} of {len(run)} mutants killed")
sys.exit(1 if failed else 0)
PY
