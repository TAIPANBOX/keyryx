# CLAUDE.md, working instructions for keyryx

Process and invariants only. **No status**: status goes stale, and a stale
instruction file is worse than none. For where the code is, read the tests and
`README.md`'s Limits section.

## What this is

Key custody and an independent witness for the agent-governance record of the
TAIPANBOX stack. `@decided 2026-10-18`: a service of its own, public, written
in Go, off every request path, owning the custody and rotation of signing keys
and an independent witness of the record.

Two roles in one binary, never in one process:

- **custody** holds keys, signs low-rate statements on request (approval
  tokens, record seal roots, audit manifests), certifies the short-lived keys
  of high-rate signers (the delegation service's token key, each producer's
  stream checkpoint key) and publishes key sets with overlap;
- **witness** reads the record read-only, checks that what it saw before is
  still there, countersigns what it sees, and keeps its own append-only log.

It is defensive. It exists so an organisation can prove what its own agents and
planes did and that nobody rewrote it afterwards. Never describe it, in code,
docs or commit messages, as tooling for acting against anyone else.

## Read before you change anything

1. `README.md`, and specifically Limits.
2. The invariants below, and the "What must never be added" list.
3. For anything that touches a key: RFC 7638 (thumbprints), RFC 7515/7517
   (JWS, JWK), FIPS 186-5 (ECDSA), FIPS 204 (ML-DSA), RFC 9162 (Merkle trees
   for append-only logs). When the code and a standard disagree, the standard
   wins and the code is the bug.

## Invariants

1. **Never on a request path.** No enforcement point, policy decision or agent
   call waits on this service. Verifiers cache what it publishes and keep
   verifying when it is down; the only synchronous calls are human-rate or
   schedule-rate (an approval being granted, a seal, a manifest asked for, a
   key renewal). The custody routes are one table, `api.Routes`, and the mux is
   built from it: `GET /healthz`, `GET /v1/state`, `GET /v1/keys` and
   `GET /v1/jwks/{name}` and `GET /v1/statements/{kid}` (cached by verifiers),
   `POST /v1/keys/{name}/sign` (an approval granted, a seal, a manifest),
   `POST /v1/keys/{name}/challenge` and `POST /v1/keys/{name}/delegate` (a key
   renewal, at most every few hours per consumer). `POST /v1/keys/{name}/rotate`
   and `POST /v1/kids/{kid}/revoke` (an operator) are a table of their own,
   `api.AdminRoutes`, served only on the admin socket (invariant 43). The
   witness routes are their own table, `witnessapi.Routes`, reads only: `GET /healthz`,
   `GET /v1/witness/head`, `GET /v1/witness/keys`, `GET /v1/witness/inclusion`,
   `GET /v1/witness/consistency`, `GET /v1/witness/entries`, asked by an auditor
   or a verifier holding an old head. *(tests: `TestTheRouteTableIsTheMux`,
   `TestTheAdminRouteTableIsTheAdminMuxAndApartFromTheOther` and
   `TestTheWitnessRouteTableIsTheMux` hold each table and its mux equal; that no
   route is called per request is held by review)*

2. **No decisions.** It signs what a consumer that was granted a key asks it
   to sign. It evaluates no policy, refuses nothing for money and judges no
   tool call. *(held by review)*

3. **No agent identity is issued here.** The delegation service issues agent
   credentials; this service certifies that service's signing key and never an
   agent. *(held by review)*

4. **No provider key is held here.** A model or tool provider's key is a
   credential to spend, held by the gateway that spends it; moving it here
   would put this service on the request path. *(held by review)*

5. **No private key leaves.** No route, log line, event or file outside the
   wrapped key store carries a private member, and the store holds private keys
   only wrapped under the root key. *(gate:
   `scripts/private-keys-stay-in-the-store.sh`, every private-key reference in
   `internal/keystore`; tests: `TestNoRouteAnswersWithAPrivateMember` over every
   route of `api.Routes` and `api.AdminRoutes` and every announcement,
   `TestTheStoreNeverWritesAPrivateKeyInTheClear`,
   `TestTheJWKCarriesNoPrivateMember`, `TestACertifiedKeyIsNeverHeld`)*

6. **A role that cannot do its job refuses to start.** A key service that came
   up holding nothing would answer and sign nothing, which reads as working; one
   that came up with a default key would sign anything. Exit code 2, and the
   message names what is missing. *(test: `TestTheWitnessRefusesToStartWithoutItsConfiguration`,
   `TestTheBuiltBinaryRefusesEachRoleWithoutItsConfiguration`,
   `TestEachRequiredWitnessVariableIsNamedWhenMissing`, `TestMalformedWitnessValuesRefuseTheStart`,
   `TestTheBuiltWitnessRefusesWithoutEachRequiredVariable`,
   `TestCustodyRefusesToStartWithoutItsConfiguration`,
   `TestCustodyRefusesWithoutEachRequiredVariableAndAnswersItsHealthPath`,
   `TestEachRequiredVariableIsNamedWhenMissing`, `TestMalformedValuesRefuseTheStart`,
   `TestAConsumerWhoseWayInIsNotConfiguredRefusesTheStart`,
   `TestANetworkAdminKeyRefusesTheStart`)*

7. **Custody and witness never share a process, a key, a uid or a data
   directory.** A compromise of custody gives the power to sign; the witness,
   which saw what was there before, is what then disagrees, and it can only if
   custody cannot reach its key or its log. The witness refuses to start when
   `KEYRYX_DATA` or `KEYRYX_ROOT_KEY_FILE` names its own directory or key file,
   or holds the same root key; it has its own key store, its own log and its
   own key, and nothing it serves writes. The uid and the volume each role runs
   under are the launcher's to set. *(test:
   `TestTheWitnessNeverSharesCustodysDataOrRootKey`; the uid and volume half is
   held by the launchers' wiring gates)*

8. **The standard library first; every dependency argued.** `crypto/ecdsa`,
   `crypto/mldsa`, `crypto/aes`, `crypto/hkdf`, `net/http` cover what this
   service does. A third-party module is argued in the pull request that adds it
   and recorded with its reason in `DEPENDENCIES.md`. *(gate:
   `scripts/dependencies-are-argued.sh`)*

9. **What this repository contributes to a stack is declared and proved by
   running.** `components.json`: everything under `checked` is asserted by
   `internal/manifest` (the binaries built, the variables read, the refusal
   exit code of the built binary); everything under `declared` carries its own
   `why`. *(tests: `TestEveryBinaryThisRepositoryBuildsIsDeclaredAndTheReverse`,
   `TestEveryEnvironmentVariableThisRepositoryReadsIsDeclaredAndTheReverse`,
   `TestEveryDeclaredEntryCarriesItsReason`,
   `TestTheBuiltBinaryRefusesEachRoleWithoutItsConfiguration`)*

10. **No quote of the owner and no attribution by name in any tracked file.**
    This repository is public. A decision is recorded as `@decided YYYY-MM-DD`
    and a paraphrase in English, never edited afterwards. *(gate:
    `scripts/no-owner-quotes.sh`)*

11. **No long dash in any tracked file.** Use a comma, a colon, parentheses or a
    short hyphen. *(gate: `scripts/no-long-dashes.sh`, which proves itself with
    `--prove`)*

12. **Every base image is pinned by digest.** *(gate:
    `scripts/base-images-pinned-by-digest.sh`)*

13. **Every scenario names a test and every named test exists.** *(gate:
    `scripts/features-are-bound.sh`)*

14. **The numbers the README states are true.** *(gate:
    `scripts/readme-numbers.sh`)*

15. **Every gate fails on its own fault and passes on what it must not catch,
    and says "measured nothing" when its subject is gone.** *(gate:
    `scripts/gates-have-teeth.sh`, which also refuses a gate in `scripts/`
    that has no case)*

16. **The root key is a file only its owner can read.** Exactly 64 hex
    characters, one optional newline, never all zero; group or other
    permission refuses the start. *(tests: `TestARootKeyReadableByGroupOrOtherIsRefused`,
    `TestAMissingOrMalformedRootKeyIsRefused`, `TestHostileRootKeyFilesNeverLoadAndNeverPanic`)*

17. **The policy is read whole or refused.** Strict JSON, version 1, names of
    one grammar, exactly one way in per consumer, no shared socket, digest or
    service account, grants only of declared keys, `sign` only on held keys and
    `delegate` only on delegated ones. Every unknown is a no. *(tests:
    `TestAMalformedPolicyIsRefused`,
    `TestHostilePolicyFilesNeverPanicAndNeverGrantAnUndeclaredKey`,
    `TestAConsumerMayUseOnlyTheKeysItWasGranted`, `TestDelegatedKeysParse`,
    `TestAMalformedDelegationPolicyIsRefused`)*

18. **No signature, and no key statement, without its line on the use log.** Each line names the
    SHA-256 of the line before; a break in the middle refuses the open, a torn
    last line is discarded; the line carries the statement's digest, never the
    statement. *(tests: `TestASignatureIsNotAnsweredWhenItsUseCouldNotBeLogged`,
    `TestATamperedLogRefusesToOpen`, `TestEveryTruncationOpensAPrefixOrRefuses`,
    `TestAGrantedConsumerGetsASignatureAndTheUseIsLogged`,
    `TestAStatementIsNotAnsweredWhenItsUseCouldNotBeLogged`,
    `TestAGrantedConsumerGetsAStatementThroughTheRoutes`)*

19. **A wrapped key opens only under its own root key, name, id and algorithm.**
    HKDF-SHA-384 info and the AES-GCM additional data both carry the three; a
    record whose id is not its public key's thumbprint, or whose private half is
    not its public key's, refuses the start; its state is invariant 30's. *(tests:
    `TestAWrappedKeyOpensOnlyUnderItsOwnRootAndName`, `TestATamperedRecordRefusesToOpen`,
    `TestARecordWhoseKidIsNotItsThumbprintRefusesTheStart`,
    `TestHostileRecordFilesNeverPanicAndNeverSignWithAnUnpublishedKey`)*

20. **A rotation publishes the next key before it signs.** The next key is in
    the key set for `KEYRYX_PUBLISH_AHEAD` before it becomes active, the key
    set's cache lifetime is at most half of that, and the retired key stays
    published so what it signed keeps verifying. *(tests:
    `TestRotationPublishesTheNextKeyBeforeItSigns`,
    `TestTheKeySetPublishesActiveNextAndRetiredButNeverRevoked`,
    `TestASecondRotationWhileOneIsPendingIsRefused`)*

21. **A revoked key is never published and never signs**, not after a restart
    either; revoking the active key promotes the next one or makes a fresh one.
    *(tests: `TestARevokedKeyIsNeverPublishedAndNeverSigns`,
    `TestTheKeySetPublishesActiveNextAndRetiredButNeverRevoked`)*

22. **A consumer signs only with a key it was granted, and is who its one way in
    says.** A socket names its consumer and nothing sent over it changes that; a
    key is compared by digest in constant time; a projected token is verified
    with the algorithm from the key, for one audience, at most an hour long, and
    bound to one service account. Nothing resolves to a default consumer.
    *(tests: `TestAConsumerCannotSignWithAKeyItWasNotGranted`,
    `TestAnUnauthenticatedCallerGetsNoSignature`, `TestAKeyBearerResolvesToItsConsumer`,
    `TestAHostileOrWrongProjectedTokenResolvesNobody`,
    `TestTheBuiltCustodySignsAndKeepsItsKeysAcrossARestart`)*

23. **A refusal answers its status and nothing else.** The reason goes to the
    operator's log, and `keyryx admin` prints the status alone. *(tests:
    `TestARefusalNamesItsReasonInTheLogAndNotInTheAnswer`,
    `TestTheAdminSocketServesOnlyRootOrCustodysOwnUser`,
    `TestTheAdminCommandAsksCustodyOnTheSocketInItsDataDirectory`)*

24. **A key statement is signed by both halves of the delegation root and
    verifies only with both.** A JWS in the General JSON Serialization with
    exactly an ES384 and an ML-DSA-65 signature over one payload whose `roots`
    name both; every claim required, none other accepted; the classical half is
    a compact JWS the estate's shared verifier accepts. The root's two halves
    rotate together. *(tests: `TestAStatementVerifiesOnlyWithBothHalvesOfItsRoot`,
    `TestTheStatementsClassicalHalfVerifiesWithAgentStackGo`,
    `TestHostileStatementsNeverParseAndNeverPanic`, `TestTheRootKeySetCarriesBothHalves`,
    `TestTheStatementVectorsHold`,
    `TestTheBuiltCustodyCertifiesADelegatedKeyAndKeepsItAcrossARestart`)*

25. **The delegation root signs nothing a request chose.** It lives in the
    reserved `keyryx.` name space, which no policy declares or grants, and the
    store's sign-on-request path refuses that space even for a key it holds;
    only the statement path signs with it. *(tests:
    `TestTheStoreNeverSignsARequestWithAReservedKey`,
    `TestAMalformedDelegationPolicyIsRefused`, `TestDelegationRefusesWhatWasNotGranted`)*

26. **Custody certifies only a key its consumer proves it holds.** A challenge
    is random, issued to one consumer for one name, answerable once within a
    minute, and used up by any attempt; the proof is the offered key's
    signature over a domain separator, the name, the consumer, the key's own
    kid and the challenge. The key offered is a public EC key and nothing else.
    *(tests: `TestAKeyIsCertifiedOnlyWithAProofOfPossession`,
    `TestAProofBindsTheKeyTheNameTheConsumerAndTheChallenge`,
    `TestHostileKeysAreRefused`, `TestHostileDelegateRequestsAreRefusedAndNeverPanic`)*

27. **A delegated key's life is bounded, and its end is kept.** A life from ten
    minutes to the name's `max_lifetime`; valid from `not_before` up to
    `not_after`; published until `not_after` plus the name's overlap and not
    after; a renewal asked while another key is valid a publish-ahead time from
    now starts that time later; at most four live keys per name, and a key may
    leave before its end only as invariant 42 says. *(tests:
    `TestNotAfterIsHonoured`, `TestTheOverlapKeepsAnExpiredKeyPublishedForItsWindow`,
    `TestARenewalIsPublishedBeforeItSigns`, `TestTheLiveKeysOfANameAreCapped`)*

28. **A key id is certified once, and a revoked one is never published or
    certified again**, nor is a key whose root key was revoked; a statement on
    disk is verified whole at every start, and one edited, moved or signed by
    another root refuses the start. *(tests: `TestAKidIsCertifiedOnceAndARevokedKidNever`,
    `TestRevokingARootKeyUnpublishesWhatItCertified`, `TestAnAdminRevokesADelegatedKey`,
    `TestStatementsSurviveARestartAndAnEditedOneRefusesTheStart`)*

29. **Custody never holds a delegated private key.** A delegated key is not in
    the store, a request carrying a private member is refused, and no file
    custody writes holds one. *(tests: `TestACertifiedKeyIsNeverHeld`,
    `TestDelegatedKeysParse`, `TestHostileKeysAreRefused`)*

30. **A key's state and a statement's revoked state on disk are custody's own
    word.** Each record carries an HMAC-SHA-256 over every member but itself,
    under a key derived by HKDF-SHA-384 from the root key (salt and info
    `keyryx/state/v1`), length-prefixed and tagged with the kind of record. A
    record whose MAC is missing, does not hold, or that predates it (version 1)
    is treated as revoked: it is neither published nor used, it is alarmed on
    stderr, on the use log (`state_alarm`) and in `GET /v1/state` at every
    start, and its file is left as it was found. An admin revoking that key
    acknowledges the alarm. What the MAC does not stop is the return of an
    earlier record custody itself wrote. *(tests:
    `TestAnEditedKeyStateIsTreatedAsRevokedAndRaisesAnAlarm`,
    `TestAnEditedActiveKeyIsReplacedNotUsed`, `TestRevokingAnAlarmedKeyAcknowledgesIt`,
    `TestAStateMACMadeWithoutTheRootDoesNotHold`,
    `TestAnEditedStatementStateIsTreatedAsRevokedAndRaisesAnAlarm`,
    `TestRevokingAnAlarmedStatementAcknowledgesIt`, `TestTheStateRouteNamesEveryAlarm`,
    `TestTheBuiltCustodyKeepsAnEditedBackKeyOutAndSaysSo`)*

31. **The witness's prefix is a byte hash, and it reads every byte it saw
    again.** For each stream it keeps the lines and bytes it read and the
    SHA-256 of those bytes, agent-passport SPEC 6.5.1's `prefix`, because the
    SPEC 6.5 chain hash leaves `prev_hash` out and a rewrite plus a re-link
    passes the chain. Every interval it hashes from byte zero, checking each
    accepted checkpoint's N on the way; a stream over `KEYRYX_WITNESS_FULL_BYTES`
    is hashed from zero every `KEYRYX_WITNESS_FULL_INTERVAL` and forward in
    between, and the log says which. Its state is its log, so a rewrite made
    while it was down is caught on its first read. What a read holds does not
    grow with the stream: bytes are hashed as they pass, a line over `MaxLine`
    is hashed in pieces and never held (a torn one is taken back out of the
    hash), only the lines the pending checkpoint records name are remembered
    (at most `MaxWanted` records an interval; those behind the read are
    answered in one pass from byte zero), and one read raises at most
    `MaxRestartFindings` restart findings per stream one by one and one more
    counting the rest (`more_restarts`, `unexplained_restarts`), high when any
    of the rest is unexplained. *(tests:
    `TestARewriteOfAnyByteItSawIsCaught`, `TestAStreamThatShrankIsCaught`,
    `TestAForwardIntervalReadsOnlyNewBytesAndAFullOneReadsAll`,
    `TestTheWitnessSurvivesARestartAndCatchesARewriteMadeWhileItWasDown`,
    `TestAnHonestStreamIsWitnessedAndRaisesNothing`, `TestHostileStreamsNeverPanic`,
    `TestAStreamReadForTheFirstTimeDoesNotHoldALineForEveryLine`,
    `TestAStreamWithNoChainRaisesABoundedNumberOfFindings`,
    `TestPendingCheckpointsAreAnsweredFromTheReadItself`,
    `TestAnUnexplainedRestartIsNeverHiddenBehindExplainedOnes`,
    `TestALineLongerThanTheBoundIsHashedNotHeld`,
    `TestCheckpointsLeftBehindAreAnsweredInOnePass`,
    `TestALineCrossingTheBoundInAnyPieceIsHashedWhole`)*

    **A file that is not there is a file truncated to nothing.** `@decided
    2026-12-25`: the witness remembers the streams it read (its log), and a
    stream or checkpoint file it read that is gone, no longer a regular file or
    cannot be opened is `witness_stream_truncated` with `bytes_now` 0, the
    registered type, once until the file is back; a file that never held a
    byte raises nothing. What was read is kept, so the file that returns is
    held to it. An events directory that cannot be listed does that for every
    stream and every interval answers an error. A finding the alert stream
    refuses is retried (at most `MaxUnsent`, in memory), and an alert stream
    deleted or replaced under the witness is opened again, only as a regular
    file with one link that the witness owns, never through a link. What an
    interval found is sent and logged though the interval fails. A checkpoint
    file looked at for a gone stream is held to its bytes as any other. *(tests:
    `TestAnAlertStreamSwappedForALinkIsNotWrittenThrough`,
    `TestAFindingOfAnIntervalThatFailsIsNotLost`,
    `TestEntriesWaitingForTheLogAreBounded`,
    `TestTheCheckpointFileOfAGoneStreamIsHeldToWhatWasRead`,
    `TestADeletedStreamIsReportedTruncatedToNothingOnce`,
    `TestAStreamDeletedWhileTheWitnessWasDownIsReported`,
    `TestADeletedCheckpointFileIsReportedOnce`,
    `TestAStreamThatComesBackIsHeldToWhatWasSeen`,
    `TestAStreamNeverSeenOrNeverWrittenIsNotReportedGone`,
    `TestAStreamReplacedByWhatIsNoFileIsReported`,
    `TestAStreamOrCheckpointFileThatCannotBeReadIsReported`,
    `TestAnEventsDirectoryGoneOrUnreadableIsNotSilent`,
    `TestAFindingReachesTheBusThoughTheAlertStreamWasDeleted`,
    `TestFindingsWaitingForTheAlertStreamAreBounded`,
    `TestACheckpointAcceptedInARebaselineReadSurvivesARestart`; mutants:
    `scripts/durability-mutants.sh`)*

32. **A checkpoint is checked by SPEC 6.5.1 format v1, step by step.** Its
    own RFC 8785 form and nothing else; its signature under a key a statement
    both halves of the delegation root signed, valid at the record's `at` and
    not revoked by the time the witness saw it, and certified for the key name
    the operator bound that stream to (`KEYRYX_WITNESS_STREAM_KEYS`, required
    with checkpoints): another producer's valid key does not sign this stream;
    its `prev`, `count`, `head` and `prefix`; and every checkpoint kept before
    must still hold. A record ahead of the stream waits for it, and so does one
    whose statement custody could not be asked for: unreachable is not
    refused. A restart is medium only when an accepted `resume` at the line
    before explains it. *(tests: `TestTheSpecVectorsVerify`,
    `TestARecordThatIsNotItsOwnCanonicalFormIsRefused`,
    `TestAnUnsignedRecordIsReportedUnsignedNeverValid`,
    `TestPrevChainsAndADroppedRecordIsRefused`,
    `TestASignatureOrAKeyThatDoesNotHoldIsRefused`, `TestATornLastLineIsIgnored`,
    `TestHostileCheckpointFilesNeverPanicAndNeverAcceptWhatWasNotSigned`,
    `TestACheckpointThatDoesNotHoldIsInvalidAndAnUnsignedOneSaysSo`,
    `TestACheckpointAheadOfTheStreamWaits`,
    `TestAKeptCheckpointCatchesARewriteTheProducerSignedAfter`,
    `TestARestartIsMediumWhenAResumeExplainsItAndHighWhenNothingDoes`,
    `TestTheCustodyClientTakesAKeyOnlyOnAStatementThatHolds`,
    `TestVerifyStreamsChecksCheckpointsAgainstTheirStatements`,
    `TestALineLinkedElsewhereIsARestart`, `TestACheckpointFileRewrittenIsReported`,
    `TestACheckpointSignedByAnotherProducersKeyIsInvalid`,
    `TestACheckpointWaitsWhileCustodyIsUnreachable`,
    `TestARealProducersCheckpointsVerifyThroughARealCustodyAndWitness`)*
37. **The witness pins the delegation root it first accepts.** The kids of the
    root key set custody first serves are an entry in the witness's own signed
    log (`delegation_root`), and a statement verifies only under those kids,
    whatever else custody serves beside them. A served set that differs from
    the pin is a high `witness_checkpoint_invalid` with subject
    `delegation-root`, raised once per set, and the set is not used until an
    operator pins it with `KEYRYX_WITNESS_DELEGATION_ROOT_PIN` (at least one
    ES384 and one ML-DSA-65 kid), which is logged in turn. A restart reads the
    pin back from the log. *(tests: `TestTheCustodyClientUsesOnlyThePinnedRoot`,
    `TestAChangedDelegationRootIsAHighFindingAndIsNotUsed`,
    `TestMalformedWitnessValuesRefuseTheStart`)*

33. **The witness's own log is an RFC 9162 Merkle tree over SHA-384, and every
    head is signed by both halves of its key.** An entry per observation, a
    head `{size, root, at}` signed ES384 and ML-DSA-65 every interval; the open
    refuses an edited, moved or reordered entry, a head that is not the root of
    what it covers, goes back, or misses a half; entries after the last head
    are dropped. Inclusion and consistency proofs are served and `keyryx verify
    log` checks it all offline, never saying OK about nothing. *(tests:
    `TestTheRootsRFC9162Specifies`, `TestTheFrontierRootIsTheTreeRoot`,
    `TestEveryInclusionProofVerifiesAndNoOtherDoes`,
    `TestEveryConsistencyProofVerifiesAndNoOtherDoes`,
    `TestHostileProofsNeverVerifyAndNeverPanic`, `TestAProofTooShortForItsSizeDoesNotVerify`,
    `TestTheLogIsAMerkleTreeAndEveryHeadIsSignedByBothHalves`, `TestAHeadThatGoesBackInTimeRefusesTheStart`,
    `TestAnEditedLogOrHeadRefusesTheStart`, `TestATornLastLineIsDiscardedAndTheLogContinues`,
    `TestHostileLogFilesNeverPanicAndNeverOpenInconsistent`,
    `TestVerifyDirSaysOkBrokenOrMeasuredNothing`, `TestTheWitnessRoutesServeProofsThatVerify`,
    `TestHostileProofQueriesAreRefusedAndNeverPanic`, `TestVerifyLogChecksAWitnessLog`,
    `TestVerifyRefusesToSayOKAboutNothing`, `TestAKeySetReadsBackAsKeysByKid`,
    `TestTheBuiltWitnessCatchesARewriteAndVerifyChecksItsLog`)*

    What the witness holds does not grow with its log. The open reads both
    files a line at a time (every check above still made), the rebuild of the
    witness's state reads the entries one at a time (`Log.Each`), and the open
    log keeps the tree's right edge, the latest head and the sizes a
    time-stamp names; entries are read from `log.ndjson` and proofs built from
    `leaves.idx` (each entry's offset and leaf, rebuilt from the log at every
    open, every line read checked against its leaf), never from memory.
    `@claude 2026-12-02`: the entry log stays append-only, because a verifier
    holding any old head is owed a consistency proof and that needs every
    leaf; the heads file does not, because the latest head commits to every
    entry and no route serves an older one. It keeps the latest head, every
    head an `anchor` entry names (the last of that size, the one stamped), and
    at most `maxLoose` (1024) others, removed by a compaction (new file,
    synced, renamed, directory synced) and by every open. A time-stamp goes in
    only through `Log.Anchor`, and only of the latest head, so the head it
    names is the one kept; a rename whose directory sync failed still swaps to
    the new file and syncs again at the next head; a failed write that could
    not be taken back stops the log until a reopen; a proof is built only from
    an index whose root is the one the log keeps in memory. This is this
    repository's reading, open to reversal; it was forced by forge's witness,
    killed at every start by a 1 GiB limit over 184 MB of entries and 305 MB of
    heads. *(tests: `TestOpeningALargeLogHoldsWhatASmallOneHolds`,
    `TestARebuildFromALargeLogHoldsWhatASmallOneHolds`,
    `TestTheHeadsFileKeepsTheLatestHeadAndEveryAnchoredOne`,
    `TestALeafIndexDamagedWhileDownIsRebuiltFromTheLog`,
    `TestProofsFromASourceAreTheProofsFromTheLeaves`,
    `TestAFailingSourceFailsTheProof`, `TestASourceThatGivesTooFewLeavesGivesNoProof`,
    `TestACompactionKeepsOnlyTheStampedHeadOfItsSize`,
    `TestTheHeadsFileGrowsToTheBoundAndNoFurther`, `TestUnsignedEntriesAreCutFromTheFile`,
    `TestAWriteThatFailsHalfwayLeavesNoTrace`, `TestATornLineLongerThanTheCapIsDiscarded`,
    `TestAHeadOverNoEntryRefusesTheStart`,
    `TestACompactionRefusesAHeadsFileThatDoesNotEndInTheLatest`,
    `TestADirectorySyncThatFailsAfterTheRenameLosesNoHead`,
    `TestAnAnchorIsTakenOnlyOfTheLatestHead`, `TestOpeningALogOfManyHeadsHoldsWhatOneHeadHolds`,
    `TestASyncThatFailsLeavesNoTrace`, `TestAFailedWriteThatCannotBeUndoneStopsTheLog`,
    `TestAFirstHeadBeforeTheEpochRefusesTheStart`,
    `TestAProofIsNotBuiltFromAnIndexEditedUnderTheOpenLog`)*

34. **A trailryx store root is attested in trailryx-sign's own bytes, and a
    sealed manifest that changed is reported.** The manifests are read as
    trailryx-node writes them and the store root computed as trailryx-verify
    does, from trailryx's source at 92dd4b6; each new root is signed with the
    witness key's ES384 half over `witness_statement`; a manifest the witness
    saw that is rewritten or gone is `witness_root_equivocated`, and a record
    grown past a seal's worth with no new root for two seal intervals is
    `witness_root_missing`, once. A record directory that is gone, does not
    read or no longer holds what was seen is said once per tenant until it
    reads as expected again, and the witness's log says it every interval.
    *(tests: `TestARecordDirectoryThatIsGoneIsSaidOnce`, `TestAManifestDecodesAsTrailryxEncodesIt`,
    `TestHostileManifestsNeverDecodeAndNeverPanic`, `TestTheStoreRootIsTrailryxVerifysConstruction`,
    `TestAStoreDirectoryIsReadAsTrailryxNodeReadsIt`, `TestTheWitnessStatementIsTrailryxSignsBytes`,
    `TestAStoreRootIsAttestedAndAnEquivocationIsCaught`, `TestAMissingRootIsReported`)*

35. **A time-stamp is accepted only when it holds, and asking for one is the
    operator's opt-in.** RFC 3161: the imprint is SHA-384 of the head, the nonce
    is the request's, the signed attributes carry the content type, the digest
    of the TSTInfo as signed and the signing certificate, the signature
    verifies, and the signer chains to a configured root with time-stamping as
    its one critical purpose. No authority is called unless
    `KEYRYX_WITNESS_TSA_URL` names one. *(tests: `TestTheRequestIsRFC3161`,
    `TestATimestampFromATSAVerifies`, `TestATimestampThatDoesNotHoldIsRefused`,
    `TestHostileTimestampResponsesNeverParseAndNeverPanic`,
    `TestTheClientPostsAQueryAndVerifiesTheReply`, `TestAFullWitnessConfigComesUp`)*

36. **Every finding is an agent-event in `keyryx.ndjson`, as SPEC 6.2's keyryx
    row registers it.** Schema v1.0, source `keyryx`, subject
    `agent://keyryx.internal/witness`, the registered type and band, one chain;
    counts and clipped hashes, never record content. *(test:
    `TestEveryFindingIsAnAgentEventInKeyryxNdjson`)*

38. **The surface the 1.0 will freeze is held now, in both directions.**
    `compat/1.0.json` names the routes, the variables, the statement claims,
    the subcommands and the witness findings. Each name is a literal in a file
    its `where` entry names, `COMPATIBILITY.md` is the rendering of the
    manifest, and each route kind equals its route table exactly. *(gate:
    `scripts/compat-surface.sh`, teeth in `scripts/gates-have-teeth.sh`; test:
    `TestTheFrozenRoutesAreTheRouteTables`)*

39. **Every text in a diagram fits its box with at least six pixels to
    spare.** The widths are Helvetica's, which Arial matches. A text no box
    holds, a transform, a tspan, a face with no measured widths and a
    non-ASCII character are refused, never skipped. *(gate:
    `scripts/svg-text-fit.sh`, teeth in `scripts/gates-have-teeth.sh`)*

40. **The README says what is published, and every image in it has alt text
    and a file behind it.** *(tests: `TestTheReadmeStatesWhatIsPublished`,
    `TestTheReadmeHasTheHouseSections`, `TestEveryImageInTheReadmeHasAltText`,
    `TestTheHouseDocumentsExist`)*

41. **An attestation is readable by the record plane's group and by no one else,
    and nothing else the witness keeps changes mode.** The witness sets each
    attestation to mode 0640 and its directories to 0750, explicitly rather than
    through the umask, so a reader in the witness's group opens it. An
    attestation is a public statement (a signature over trailryx's witness
    statement, with its public key) and carries no secret; keys and the witness's
    log keep their modes. A refused mode change fails the attestation and files
    nothing. *(test: `TestAnAttestationIsGroupReadableAndItsDirectoriesToo`; the
    refusal half is `TestAFailedModeChangeWritesNoAttestation`)*

42. **At the bound a new key retires its owner's oldest, and only once no token
    the old key signed can still be alive.** `@decided 2026-11-07`: a restart of
    a consumer may not cost a slot for a key's whole life, the private half stays
    in memory, and the bound on published keys holds. A consumer signs with the
    newest key that has begun (keyclient's `validLocked`, tokenfuse's `key_at`), so
    the oldest key signed nothing after the next key's `not_before`, and the name's
    overlap is how long a token lives. So the oldest leaves when the next key has
    been signing for the overlap, and until then the new key is refused as it
    always was at the bound. `@claude 2026-11-07`: the rest is this repository's
    reading, open to reversal. It takes an overlap at least as long as the longest
    token, as the end of a key's life already does, and one signing process per
    owner of a name: keys of several live processes of one owner would be retired
    while in use, and both launchers run one.

    Only a key of the same owner goes, and an owner with one live key loses
    nothing. A retired key leaves the set and is not a revoked one: nothing says
    it was stolen, its statement stands, and what it signed in its life still
    verifies at the witness, which reads `revoked_at` and would refuse a record
    seen after it. An admin can still revoke it. The retirement is a line on the
    use log before it happens (invariant 18) and a record of its own under
    `retired/`, under the state MAC of invariant 30 with its own kind; a record
    that does not hold is a revocation and an alarm, and a file custody cannot have
    written refuses the start. It is its own file so that no statement record
    changes form: an older release opened on the directory after a rollback reads
    every statement it knows, publishes the retired keys again until their end,
    and is back to refusing at the bound. The old key
    leaves on disk before the new one arrives, so a death between the two writes
    leaves one key fewer, never one more than the bound. What the MAC does not stop
    is the file being deleted, which is invariant 30's limit: it puts back a key
    whose private half died with its process.
    *(tests: `TestAStartPastTheCapRetiresTheOldestKeyOfItsOwner`,
    `TestEveryStartPastTheCapGetsAKey`, `TestTheOldestKeyStaysWhileATokenItSignedCouldStillLive`,
    `TestAKeyOfAnotherOwnerIsNeverRetired`, `TestNoScheduleOfStartsBreaksTheBoundOrCutsALiveToken`,
    `TestTheOldestKeyIsStillTheOldestAfterARestartOfCustody`, `TestARetiredKeyIsNotARevokedKey`,
    `TestACheckpointSignedBeforeItsKeyRetiredStillVerifiesAtTheWitness`,
    `TestARetirementSurvivesARestartOfCustody`, `TestAnEditedRetirementIsTreatedAsRevokedAndRaisesAnAlarm`,
    `TestAFileCustodyNeverWroteInTheRetiredDirectoryRefusesTheStart`,
    `TestRevokingAnAlarmedRetirementAcknowledgesIt`, `TestNoKeyIsRetiredWhenItsLineCouldNotBeLogged`,
    `TestNoKeyIsCertifiedWhenTheRetirementCouldNotBeWritten`,
    `TestAKeyLeavesOnDiskBeforeItsReplacementArrives`,
    `TestARetirementIsOnTheUseLogAndTheInventoryNamesIt`; the live run: `labs/five-starts`)*

43. **A key changes only on the machine, and the bus hears of it.**
    `@decided 2026-11-23`: rotating and revoking a custody key is done only with
    a command on the machine, through custody's unix socket, by root, with no
    admin key over the network; a console shows key state read only; each change
    is announced on the bus. So `api.AdminRoutes` (rotate, revoke) is served on
    `KEYRYX_DATA/admin.sock` alone, mode 0600 inside the 0700 data directory, one
    request per connection, to a peer whose uid the kernel reports (SO_PEERCRED)
    as 0 or custody's own; a request with no peer credentials, or from any other
    uid, is refused, and every non-Linux build refuses all of them.
    `KEYRYX_ADMIN_KEYS` set to anything but empty refuses the start.
    `@claude 2026-11-23`: serving custody's own uid beside root is this
    repository's reading, open to reversal: that uid can already read the root
    key and the data directory, so it gains nothing, and without it a container
    run as non-root (Kubernetes `runAsNonRoot`) has no way to rotate at all.
    Admin changes are made one at a time: the key first, then its use-log line
    (`admin:uid=<n>`) and its announcement in the outbox (`internal/announce`),
    each written whatever the other did, and answered after all three: `key_rotated` (info: `name`, `kid`,
    `previous_kid`, `alg`) for each new key, a fresh key replacing a revoked
    active one included, and both halves of a root rotation; `key_revoked`
    (high: `name`, `kid`, `alg`) for a held or a delegated kid. Each kid is
    announced once: what the outbox already holds is not announced again, and
    a change whose announcement did not queue (503, the change stands) is
    announced by the next ask, a second rotation or revocation. A root half
    the outbox counts fewer rotations for than the other is the only half a
    root rotation rotates, so a rotation that stopped after one half is
    completed, however late. The outbox takes back a failed append, delivers
    to `KEYRYX_EVENTS` (required; not `keyryx.ndjson`, not inside
    `KEYRYX_DATA`) in order and at least once, by a loop that opens the stream
    itself, never following a link, and writes only into the file it opened and
    checked, a regular file with one link owned by custody's uid (the bus
    directory is shared, and a link planted or swapped in at the name must not
    make custody append to its own use log), and tries once more on stop, so a
    writer holding the bus's lock
    delays an announcement and never an answer or custody's start. A
    consumer's renewals and retirements are not announced. *(tests: `TestTheAdminSocketServesOnlyRootOrCustodysOwnUser`,
    `TestRotationAndRevocationAreNotServedOverTheNetwork`,
    `TestTheAdminRouteTableIsTheAdminMuxAndApartFromTheOther`,
    `TestThePeersUIDIsTheKernelsWord`, `TestANetworkAdminKeyRefusesTheStart`,
    `TestEveryAdminChangeIsAnnounced`, `TestAnAdminRevocationOfADelegatedKeyIsAnnounced`,
    `TestARenewalOrARetirementIsNotAnnounced`, `TestAHalfFinishedRootRotationIsCompleted`,
    `TestNoAdminChangeWithoutAnAnnouncer`,
    `TestAnAdminChangeWhoseAnnouncementDidNotQueueIsHealedByAskingAgain`,
    `TestAnAdminChangeWhoseUseLogDidNotWriteIsStillAnnounced`,
    `TestAFailedAppendIsTakenBackAndTheOutboxStillReads`,
    `TestTheBusIsOpenedByTheDeliveryLoop`, `TestAChangeMadeJustBeforeAStopIsDelivered`,
    `TestTheBusStreamIsCustodysOwnRegularFile`,
    `TestHasAndCountReadTheWholeHistory`, `TestACursorWriteLeftBehindIsCleared`,
    `TestTheStateRouteSaysHowManyChangesWaitForTheBus`,
    `TestAnAnnouncementIsAnAgentEventFromCustodyOnTheChain`,
    `TestAnAnnouncementWaitsForTheBusAndSurvivesARestart`,
    `TestDeliveryStopsAtTheFirstRefusalAndKeepsTheOrder`, `TestEnqueueDoesNotWaitForTheBus`,
    `TestATornLastLineIsDroppedAndTheOutboxGoesOn`, `TestAnOutboxCustodyDidNotWriteRefusesToOpen`,
    `TestOnlyTheShapesSpecFixesAreEnqueued`, `TestTheOutboxIsCustodysAlone`,
    `TestTheAdminCommandRefusesWhatItCannotSend`,
    `TestTheBuiltCustodyRotatesAndRevokesThroughItsAdminSocketAndTellsTheBus`)*

44. **Custody can publish what it certified into a directory of its own, for a
    reader on the machine that may open no connection.** `@decided 2026-11-25`:
    heraldyx, which opens no connection but its one way out (mail), gets
    custody's key statements through a file, not the network; custody writes
    public copies, atomically, and heraldyx reads them read only. So with
    `KEYRYX_STATEMENTS_DIR` set (refused unless a real directory owned by
    custody's uid, writable by nobody else, apart from `KEYRYX_DATA` and the
    bus's directory), custody keeps in it `delegation-root.jwks.json`, the
    bytes `GET /v1/jwks/keyryx.delegation-root` serves (refused too when it
    holds the root key file or the consumers' sockets; paths compared after
    links are followed), and for every delegated
    key `<kid>.json`, `{statement, revoked_at}` as `GET /v1/statements/{kid}`
    serves them; nothing else, and nothing from the store. Every write goes
    through the open directory (`os.Root`), to a new file synced, mode 0644,
    renamed over the old, and is of the registry's state when it is made, so an
    older state never lands after a newer one. A start removes temporary files,
    refuses a name custody never writes, refuses a copy custody's data cannot
    have written (a kid it does not know, a revocation it does not hold: its
    data is older than what it published, restored over it), and writes
    everything. Every admin call that touches the root marks its key set to be
    copied again however the call ends. A revocation and
    a change of the root are written as a step of the admin change of invariant
    43, tried whatever the other steps did, and answer 503 when the copy failed
    (the change stands); a certification is copied soon after its answer, which
    never waits on it. A copy that failed waits (`unexported` in
    `GET /v1/state`) and is tried again every few seconds. *(tests:
    `TestCheckRefusesADirectoryCustodyMustNotWrite`,
    `TestOpenBringsTheDirectoryToCustodysState`,
    `TestOpenRefusesADirectoryHoldingWhatCustodyNeverWrites`,
    `TestAWriteIsOfTheStateAsItStandsNotOneQueuedEarlier`,
    `TestAFailedWriteWaitsAndIsTriedAgain`, `TestOnlyAKidNamesAFile`,
    `TestAStartOverCopiesNewerThanCustodysDataRefuses`,
    `TestMarksWritesAndFlushesTogetherLeaveTheLatestState`, in
    `internal/export`; `TestACertificationIsMarkedForTheReadersCopy`,
    `TestARevocationOfADelegatedKeyIsCopiedAsPartOfTheChange`,
    `TestARevocationWhoseCopyFailedAnswers503AndStands`,
    `TestAChangeOfTheRootRewritesItsKeySetForTheReader`,
    `TestTheRootSetIsWhatTheKeySetRouteServes`, in `internal/api`;
    `TestTheStatementsDirectoryIsCustodysOwnAndApart`, in `internal/config`;
    `TestTheBuiltCustodyPublishesItsStatementsForAReaderOnTheMachine`)*

45. **A key's record is on disk before memory says it, and a revocation is
    closed when the write fails.** `@decided 2026-12-25`: every change of a
    held key writes atomically (temporary file, file synced, renamed,
    directory and its parent synced, every error returned) and only then
    changes what custody holds, so an ask that failed is written by the next
    one and never answered as done from memory. A promotion retires the old
    key before it activates the new one, so a failure between them leaves no
    active key and never two; a new key whose write failed after the rename is
    removed, so no name gains a second next or active key. A revocation is the
    one exception, for a held key and a delegated one alike: the key leaves use
    and the key sets at once, whatever the disk answers, the bus hears of it,
    the ask answers an error that says so until the record is durable, the
    state route alarms `revocation_not_durable`, and the next use tries the
    write again. A held key's revocation is written before any other key of its
    name is made or switched, and asking again completes a missing replacement.
    A statement's record is written when its directory, the one above and the
    data directory are synced. What this does not stop: a restart before the
    write lands brings the key back.
    *(tests:
    `TestARevocationWhoseWriteFailedIsWrittenByTheNextAsk`,
    `TestARevocationWhoseReplacementFailedIsCompletedByTheNextAsk`,
    `TestAPromotionThatFailsHalfWayNeverLeavesTwoActiveKeys`,
    `TestARotationWhoseWriteFailedLeavesNoSecondNextKey`,
    `TestAFirstKeyWhoseWriteFailedIsMadeByTheNextStart`,
    `TestADirectoryThatCannotBeSyncedIsAFailedWrite`,
    `TestAnUnwrittenRevocationIsWrittenBeforeAnotherKey`,
    `TestAPromotionWritesAnUnwrittenRevocationFirst`,
    `TestARevocationOfANextOrRetiredKeyThatDidNotWriteIsWrittenByTheNextAsk`,
    `TestAnUnwrittenRevocationIsShownAndWrittenOnTheNextUse`,
    `TestAFileThatCannotBeSyncedIsAFailedWrite`,
    `TestADelegatedRevocationThatDidNotWriteHoldsAndIsWrittenByTheNextAsk`,
    `TestAnUnwrittenDelegatedRevocationIsShownAndWrittenOnUse`,
    `TestAStatementDirectoryThatCannotBeSyncedIsAFailedWrite`,
    `TestADelegatedRevocationThatDidNotWriteIsOutOfTheKeySetAndAnnounced`,
    `TestARevocationNotYetOnDiskIsSaidInTheAnswerAndTheState`,
    `TestARevocationThatDidNotWriteIsOutOfTheKeySetAndAnnounced`,
    `TestARevocationCompletedByASecondAskAnnouncesTheReplacement`; mutants:
    `scripts/durability-mutants.sh`)*

## What must never be added without a conversation

- **A route on any request path**: anything a door, a policy decision point or
  an agent calls per call (invariant 1).
- **A decision**: a policy, an allow or a deny of anything but the use of a key
  by the consumer it was granted to (invariant 2).
- **Agent identity issuance** (invariant 3) and **provider keys** (invariant 4).
- **A metered dependency**: a cloud KMS client, a paid time-stamping authority,
  object storage with retention, or anything else that costs money to run, until
  the owner's decision is recorded first. A KMS adapter is a later option the
  owner decides on, not a default.
- **Any path that returns, logs or serialises a private key** outside the wrapped
  store (invariant 5).
- **A sign route for a key the caller was not granted**, or a key set that still
  publishes a revoked key id.
- **A rotation or revocation reachable over the network**, an admin key or
  token, or an admin change that is not announced (invariant 43).
- **Any path that signs caller-chosen bytes with the delegation root**, or a key
  statement issued without a proof of possession (invariants 25 and 26).
- **Custody and witness in one process** (invariant 7).
- **A witness route that writes**, or a default time-stamping authority: an
  outbound call to a third party is the operator's opt-in (invariant 35).

## Tier

**T3** for anything touching a key, a signature, a statement format, the store,
consumer authentication or the witness log: a wrong answer there is silent. That
means scenarios first, every new test red first against the unfixed code,
mutation testing of the product code with each mutant named beside the test
that caught it, and a gate with teeth where the rule is structural.

## Gates

```sh
test -z "$(gofmt -l .)"
go vet ./...
staticcheck ./...
go test -race ./...
go build ./...
./scripts/features-are-bound.sh
./scripts/readme-numbers.sh
./scripts/base-images-pinned-by-digest.sh
./scripts/dependencies-are-argued.sh
./scripts/no-owner-quotes.sh
./scripts/no-long-dashes.sh
./scripts/private-keys-stay-in-the-store.sh
./scripts/compat-surface.sh
./scripts/svg-text-fit.sh
./scripts/durability-mutants.sh
./scripts/gates-have-teeth.sh   # needs a clean tree; run it after committing
```

CI also runs `govulncheck ./...` and `gosec -quiet ./...` in its `security`
job. A finding is fixed or argued in the pull request; a `#nosec` carries its
rule and its reason on the same line.

## Working loop

1. Branch off `main`, one logical increment per branch.
2. Scenarios first (`features/*.feature`, each bound to a test by
   `# @test:<TestName>`), then the tests, red first, then the code.
3. Every gate above passes; the teeth run after committing.
4. Conventional Commits; the co-author trailer names the model that did the
   work.

## Distribution

Published as `ghcr.io/taipanbox/keyryx` by `.github/workflows/release.yml` on a
`v*` tag push: static, distroless, non-root, `linux/amd64` and `linux/arm64`,
signed keyless with cosign by digest, an SBOM and a build-provenance attestation
attached. No moving tag (`:latest`, `:main`) is ever published. The version the
binary reports (`main.version`) is stamped from the tag at build time.

## Coverage floor

Total test coverage measured in CI may not fall below the number in `.coverage-floor`, and that number may only rise: it was set to the first CI measurement minus one point, and is raised when coverage rises. The goal is 90% (the `# target:` line in that file); the floor is raised towards it, and the job summary prints the total, the slack above the floor and the gap to the target. *(gate: `scripts/coverage-floor.sh check` and `ratchet` in CI; teeth cases in `scripts/gates-have-teeth.sh`)*

## Mutation testing

A weekly run (`.github/workflows/mutation.yml`, Sundays, also by hand with `workflow_dispatch`) breaks the product code one fault at a time with gremlins v0.6.0 and puts the count of killed and surviving mutants on the run page. Measured, not gated: no score is required yet.
