// INT-021 version 7
// People may request access packages they are eligible for. The resource owner decides, and access ends when the package's time runs out.
// Owner: Mara Chen
// Effect: Eligibility comes from department and site.
// Effect: The package owner approves; no one approves their own request.
// Effect: Access is removed automatically at expiry, with a reminder 7 days before.

@intent("INT-021")
@intent_version("7")
@rule("1")
permit (
  principal,
  action == Action::"request",
  resource is AccessPackage
) when { resource.eligible.contains(principal.department) };
