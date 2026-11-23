// INT-011 version 2
// Help desk may retrieve a LAPS password or BitLocker key with a ticket and step-up sign-in. The secret rotates after use.
// Owner: Sam Whitaker
// Effect: Requires a ticket number and phishing-resistant step-up.
// Effect: Secret shown for 10 minutes, then rotated by a flight.
// Effect: Every retrieval alerts Security.

@intent("INT-011")
@intent_version("2")
@rule("1")
permit (
  principal in Role::"helpdesk",
  action == Action::"retrieveSecret",
  resource is Computer
) when {
  resource.tier == 2 &&
  context.stepUp &&
  context.ticket != ""
};
