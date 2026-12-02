---
document_id: NSH-IT-240
title: Multi-Factor Authentication Support Standard
tenant_id: northstar-health
department: information-technology
revision: 2026.1
status: active
effective_date: 2026-01-01
knowledge_version: 2026.1
allowed_roles: employee,clinical_ops,compliance,it_admin
target_pages: 5
---
FICTION — INTERNAL OPERATIONS ONLY — NO PATIENT DATA — NOT MEDICAL ADVICE

# Multi-Factor Authentication Support Standard

## Purpose

This standard describes enrollment, routine support, reset, and troubleshooting for multi-factor authentication used with Northstar Health accounts. Its aim is to restore legitimate access without allowing a caller, stolen password, or unexpected approval request to become a shortcut around identity controls.

## Scope

The requirements apply to employees, contractors, Service Desk staff, and identity administrators using or supporting ordinary workforce accounts. They cover approved authenticator applications, hardware security keys, and other methods shown in the enrollment portal. Privileged identities and service accounts use restricted recovery procedures and are not reset through the ordinary queue.

## Definitions

**Multi-factor authentication (MFA)** requires an account holder to present more than one type of proof. A **registered authenticator** is a device, application, or key linked to an identity. A **reset** removes or replaces an existing method after identity proofing. A **recovery code** is a single-use value issued by an approved process, not a permanent password substitute.

## Support entry point

Help desk staff use ticket category IAM-MFA for ordinary resets. The ticket must identify the affected account, support channel, reason for the request, proofing method completed, authenticator disposition, action taken, and outcome. Passwords, one-time codes, push approvals, and recovery secrets must never be copied into the ticket.

Users should contact the Service Desk from a known Northstar channel when possible. A manager may confirm work context but may not authenticate in place of the user. The technician follows the approved proofing options displayed for the account rather than improvising questions from public or personnel information.

## Error MFA-042

MFA-042 means the registered authenticator clock is outside the accepted window. Time-based passcodes depend on the authenticator and identity service agreeing on the current time. The code does not mean the user's password is wrong, and it normally does not require removing the method.

For MFA-042, the user enables automatic date, time, and time zone on the registered device, confirms network time is available, and tries a newly generated code. If drift continues after synchronization, the Service Desk records the device type and observed error, then routes the case for authenticator review.
[[PAGE]]
# Multi-Factor Authentication Support Standard — 2

## Initial enrollment

Enrollment begins after the worker's account is active and the required security orientation is available. The user signs in through the approved enrollment portal, selects an allowed method, and completes the displayed registration. Service Desk personnel may guide the sequence but do not take control of a personal authenticator or ask the user to read a current passcode aloud unless the approved assisted flow specifically displays that step.

A mobile authenticator must come from the official application store and run on a supported device. Hardware keys are recorded by inventory identifier and issued to one user. The user registers at least the minimum number of methods shown for the account so loss of one device does not create an avoidable support emergency.

## Method selection

Phishing-resistant methods should be used where the application supports them. A hardware key or platform authenticator is preferred for elevated-risk work. Time-based codes may be used where approved. Text or voice delivery, when available, is treated as a limited fallback and not assumed to be acceptable for every application.

Users must not register a shared phone, a coworker's device, a public computer, or an authenticator administered by another employer. A company-managed phone may be enrolled to its assigned user. A personal device follows the BYOD privacy and support boundaries in NSH-IT-230.

## Everyday use

An authentication request should be approved only when the user initiated the sign-in and the location, application, or displayed number is expected. Repeated or unexplained requests are declined and reported. Approving a push merely to stop notifications can grant access to someone who already has the password.

Security keys must be kept separately from written passwords and may not be loaned. Recovery codes are stored in the approved protected location, not in email, chat, or a note attached to the computer. Screenshots of QR enrollment images are prohibited because the image can reproduce the authenticator seed.

## Device replacement

Before replacing a working phone, the user adds an approved method on the new device and tests it, then removes the old registration. If the old device is lost or unavailable, use the reset procedure on the following page. Restoring a consumer phone backup does not prove that the business authenticator remained securely registered.
[[PAGE]]
# Multi-Factor Authentication Support Standard — 3

## Ordinary reset prerequisites

Open an IAM-MFA ticket and locate the correct directory identity using the unique account identifier. Review account risk signals and the stated reason for the reset. If the account is locked because of a security event, stop and follow the direction of Information Security rather than clearing the method.

Identity proofing must use an approved combination available in the support workflow. The technician may use a known corporate callback, a verified manager-assisted step, an existing registered method, or an in-person badge check where the workflow permits. Personal trivia and information easily found online are not acceptable proof.

## Reset procedure

1. Ask the user to describe the failed method and confirm whether the associated device or key is lost, replaced, or still in their control.
2. Complete the displayed proofing steps and record only the method category and result.
3. Revoke the unavailable authenticator and active sessions when loss or theft is suspected.
4. Issue a time-limited enrollment path through the identity system; do not send a reusable bypass code by ordinary email.
5. Have the user register a new approved method and complete a fresh authentication.
6. Confirm that the old method no longer appears and that access works in the intended application.
7. Close the IAM-MFA ticket with the verification time and any follow-up action.

If proofing cannot be completed, the technician does not lower the standard because work is urgent. The case is escalated to the identity duty lead, who selects an approved higher-assurance recovery route or confirms that access must wait.

## Lost or stolen authenticator

The Service Desk revokes the registered method and relevant sessions once the identity and loss report are confirmed. The user is also directed to report a lost company device through the device process. Information Security reviews cases involving unexpected requests, suspicious login notices, or signs that the lost authenticator was unlocked.

## In-person support

At a Northstar site, support staff may compare the person to the active building badge when the approved workflow lists that option. They do not photograph the badge or retain government identification. A lost badge and failed MFA together require separate handling; one unresolved control cannot be used as proof for the other.
[[PAGE]]
# Multi-Factor Authentication Support Standard — 4

## Troubleshooting sequence

Start with the exact message, method, application, device time, network condition, and most recent successful use. Confirm that the user is signing in to the expected Northstar address. Test only after the user closes stale browser sessions and opens a new attempt. Repeated blind retries can trigger risk controls and make the original fault harder to identify.

For a push method, verify data connectivity and notification permissions without asking the user to approve an unsolicited request. For a hardware key, check the supported browser, connector, and whether the application expects a touch or device PIN. For a time-based code, use the MFA-042 guidance when clocks are out of sync.

## Verification

A support action is complete when the user successfully authenticates to the intended service, the replacement method appears in the authoritative registration view, and revoked methods are absent. The technician checks that no temporary enrollment mechanism remains active beyond its intended period. A screenshot supplied by the user is not a substitute for the system state.

## Privileged and nonhuman accounts

A privileged account reset follows NSH-IT-520 instead of this standard. The restricted runbook requires its own authorization, dual approval, rotation controls, and verification. Do not place privileged recovery material in an IAM-MFA ticket or route it through an employee reset path.

Service accounts do not have a human user who can complete ordinary identity proofing. Their credentials, owners, dependent systems, and recovery envelopes are managed separately. If the account type is uncertain, pause the reset and ask the identity duty lead to classify it.

## Security escalation

Escalate immediately when the user reports authentication requests they did not initiate, a method changed without their action, an unknown device appears, or a reset request conflicts with recent account activity. Preserve the IAM-MFA reference and open the appropriate security intake without copying passcodes or secrets.

## Failed reset recovery

If a reset removes the wrong method or affects the wrong identity, stop further changes, notify the identity duty lead, and preserve the event trail. Corrective enrollment requires fresh authorization and proofing. Never edit the ticket to conceal the initial error.
[[PAGE]]
# Multi-Factor Authentication Support Standard — 5

## Roles and responsibilities

Users protect authenticators, decline unexpected requests, maintain accurate device time, and report loss promptly. Managers support scheduling and work continuity but do not approve authentication on another person's behalf. The Service Desk performs ordinary IAM-MFA support. Identity and Access Management maintains enrollment controls and restricted recovery paths. Information Security reviews suspicious events and directs containment.

## Recordkeeping

Tickets contain the account identifier, issue, proofing category, reset action, method disposition, verification, and technician. They exclude passwords, active passcodes, QR images, authenticator seeds, recovery secrets, and copies of personal identification. Security details belong in the linked restricted case.

Reports and ticket records follow the applicable retention class in NSH-COMP-320. A legal or compliance hold takes priority over routine disposal. Access to support records is limited according to job function and case need.

Identity administrators reconcile reset tickets with authenticator-change events and temporary enrollment expirations. Unmatched changes are referred for review. The reconciliation report contains identifiers and outcomes, not authenticator secrets.

## Training and quality review

Service Desk staff complete authentication-support training before performing assisted resets. Supervisors periodically review a sample of tickets for correct proofing, prohibited secret handling, verification, and escalation. A quality review is used to improve the process and does not authorize changing historical entries.

Employees receive guidance during onboarding and annual security training. The guidance emphasizes recognizing their own sign-in requests, protecting recovery material, synchronizing device time, and reporting unexplained activity.

## Exceptions

Accessibility needs may require an approved method different from the usual mobile approval. The Service Desk coordinates with the accessibility process and Information Security to select a supported equivalent without recording medical details. No exception permits a shared authenticator or unverified reset.

## Related documents

- NSH-IT-230, Bring Your Own Device Standard
- NSH-IT-310, Security Incident Intake Standard
- NSH-IT-520, Service Account Recovery Runbook
- NSH-COMP-320, Records Retention Schedule

## Ownership and revision history

The Director of Identity and Access Management owns this standard. The Service Desk maintains user instructions, and Information Security approves proofing controls.

| Revision | Effective date | Summary |
| --- | --- | --- |
| 2026.1 | 2026-01-01 | Defined IAM-MFA handling, MFA-042 clock correction, and separation of privileged recovery. |

## Support questions

Users contact the Service Desk for enrollment and ordinary resets. Technicians consult the identity duty lead when proofing cannot be completed or the account type is unclear.

