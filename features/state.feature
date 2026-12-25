Feature: The state of a key on disk is custody's own word
  Whether a key is published, and whether it signs, is decided by its state:
  active, next, retired or revoked, and for a delegated key whether its
  statement was revoked. That state is written beside the key in the data
  directory, so it carries a MAC under a key derived from the root key, and a
  writer of the data directory who edits it does not take a revoked key back
  into a key set: custody treats a state it cannot vouch for as revoked and
  raises an alarm.

  @decided 2026-10-18: the revoked state of a key and of a statement is
  authenticated under the root key; a state whose MAC fails is treated as
  revoked and alarmed, rather than refusing the start.

  # @test:TestAnEditedKeyStateIsTreatedAsRevokedAndRaisesAnAlarm
  Scenario: An edited key state is revoked and alarmed
    Given a revoked key and an active one, and each state field edited in turn, its MAC removed, replaced by another record's, or the record put back to version 1
    When custody starts
    Then it starts, the edited key is neither published nor used, the inventory says revoked, and an alarm names it; an honest restart raises none

  # @test:TestAnEditedActiveKeyIsReplacedNotUsed
  Scenario: An edited active key is replaced, not used
    Given the active key's record edited
    When custody starts
    Then a fresh key signs, the edited one is alarmed, and its record is left as it was found

  # @test:TestRevokingAnAlarmedKeyAcknowledgesIt
  Scenario: An operator acknowledges an alarm by revoking the key
    Given an alarmed key
    When an admin revokes it and custody restarts
    Then the alarm is gone and the key stays unpublished

  # @test:TestAStateMACMadeWithoutTheRootDoesNotHold
  Scenario: A MAC made without the root key does not hold
    Given a state edited and given a MAC in the right format under a key derived from no secret or from a zero root
    When custody starts
    Then the key stays revoked and is alarmed

  # @test:TestAnEditedStatementStateIsTreatedAsRevokedAndRaisesAnAlarm
  Scenario: An edited statement state is revoked and alarmed
    Given a revoked statement and a live one, each edited back, given another's MAC, stripped of its MAC or put back to version 1
    When custody starts
    Then it starts, the edited key is not published, its statement reads as revoked, and an alarm names it

  # @test:TestRevokingAnAlarmedStatementAcknowledgesIt
  Scenario: An operator acknowledges a statement alarm by revoking it
    Given an alarmed statement
    When an admin revokes it and custody restarts
    Then the alarm is gone and the key stays unpublished

  # @test:TestTheStateRouteNamesEveryAlarm
  Scenario: The state route names every alarm
    Given a held key and a delegated key, each revoked and then edited back on disk
    When custody restarts and its state is read
    Then both are named as alarms, of the right kind, and neither is published

  # @test:TestTheBuiltCustodyKeepsAnEditedBackKeyOutAndSaysSo
  Scenario: The built binary keeps an edited-back key out and says so
    Given the built binary, a key rotated and revoked by an admin, and then its record edited back
    When the process is restarted
    Then the key is not published, the state route names it, stderr says ALARM, and the use log holds the alarm

  # @test:TestARevocationWhoseWriteFailedIsWrittenByTheNextAsk
  Scenario: A revocation that did not write is not answered as done
    Given an active key and a disk that fails at any step of a write
    When it is revoked, then revoked again with the disk working
    Then each ask with the disk failing answers an error with the key already out of use, the ask with the disk working writes it, and a restart does not bring the key back

  # @test:TestARevocationWhoseReplacementFailedIsCompletedByTheNextAsk
  Scenario: A revocation whose replacement did not write is completed
    Given an active key, with a next key or without one
    When the replacement's write fails
    Then custody starts, the key stays revoked, and asking again leaves an active key

  # @test:TestAPromotionThatFailsHalfWayNeverLeavesTwoActiveKeys
  Scenario: A rotation cut half way never leaves two active keys
    Given a next key whose time has come
    When either of the two writes of the switch fails
    Then the next use completes it, and custody starts with one active key

  # @test:TestARotationWhoseWriteFailedLeavesNoSecondNextKey
  Scenario: A rotation that did not write leaves no key behind
    Given a disk that fails at any step of a write
    When a rotation is asked and then asked again
    Then there is one next key and custody starts

  # @test:TestAFirstKeyWhoseWriteFailedIsMadeByTheNextStart
  Scenario: A first key that did not write is made at the next start
    Given a declared name with no key and a failing disk
    When custody starts and then starts again with the disk working
    Then the first start is refused and the second holds one active key

  # @test:TestADirectoryThatCannotBeSyncedIsAFailedWrite
  Scenario: A record is written when its directory is synced
    Given a key directory, or its parent, that cannot be synced
    When a key is revoked
    Then the revocation answers an error, the key is out of use at once, and the revocation is not yet taken as written

  # @test:TestARevocationCompletedByASecondAskAnnouncesTheReplacement
  Scenario: The bus hears of a replacement made by the second ask
    Given a revocation whose replacement did not write
    When it is asked again
    Then the revocation and the new active key are announced once each

  # @test:TestAnUnwrittenRevocationIsWrittenBeforeAnotherKey
  Scenario: An unwritten revocation is written before another key is made
    Given a next key whose revocation did not write
    When a rotation is asked
    Then no key is made until the revocation is written

  # @test:TestAPromotionWritesAnUnwrittenRevocationFirst
  Scenario: An unwritten revocation is written before a switch
    Given an active key whose revocation did not write, and a next key whose time comes
    When the switch is made
    Then the revocation is written first and custody starts with one active key

  # @test:TestARevocationThatDidNotWriteIsOutOfTheKeySetAndAnnounced
  Scenario: A revocation the disk refused is out of the key set and on the bus
    Given a disk that refuses every write
    When a key is revoked
    Then the ask answers an error, the key is not published, and key_revoked is announced once

  # @test:TestARevocationOfANextOrRetiredKeyThatDidNotWriteIsWrittenByTheNextAsk
  Scenario: A next or retired key's revocation is written by the next ask
    Given a next key, or a retired one, and a disk that fails at any step of a write
    When it is revoked, again, and once more with the disk working
    Then only the last ask succeeds and a restart finds the key revoked

  # @test:TestAnUnwrittenRevocationIsShownAndWrittenOnTheNextUse
  Scenario: An unwritten revocation is shown, and written on the next use
    Given a revocation that did not write
    When the disk works again and custody is used
    Then the record is written without another ask, and the replacement waits for the ask that announces it

  # @test:TestAFileThatCannotBeSyncedIsAFailedWrite
  Scenario: A record's bytes are synced before it takes its name
    Given a record that cannot be synced
    When a rotation is asked
    Then it answers an error and custody starts

  # @test:TestADelegatedRevocationThatDidNotWriteHoldsAndIsWrittenByTheNextAsk
  Scenario: A delegated key's revocation holds when its write fails
    Given a certified key whose record cannot be written or whose directory cannot be synced
    When it is revoked
    Then the key is out of the key set at once, every ask answers an error until the record is durable, and it is never certified again

  # @test:TestAnUnwrittenDelegatedRevocationIsShownAndWrittenOnUse
  Scenario: An unwritten delegated revocation is shown and written on use
    Given a delegated revocation that did not write
    When the disk works again and the key set or the state is read
    Then the record is written and nothing is owed

  # @test:TestAStatementDirectoryThatCannotBeSyncedIsAFailedWrite
  Scenario: A statement is written when its directories are synced
    Given a statement directory, its parent or the data directory that cannot be synced
    When a key is certified
    Then the ask answers an error

  # @test:TestADelegatedRevocationThatDidNotWriteIsOutOfTheKeySetAndAnnounced
  Scenario: A delegated revocation the disk refused is on the bus and says so
    Given a disk that refuses the statement's record
    When the key is revoked
    Then the answer says the revocation is not on disk and to ask again, and key_revoked is announced once

  # @test:TestARevocationNotYetOnDiskIsSaidInTheAnswerAndTheState
  Scenario: What is not on disk is said by the answer and the state
    Given a disk that refuses every write
    When a key is revoked
    Then the answer and the state route say the revocation is not on disk, and the state stops saying it once written
