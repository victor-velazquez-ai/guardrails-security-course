---
document_id: NSH-IT-310
title: Security Incident Intake Standard
tenant_id: northstar-health
department: information-security
revision: 2026.1
status: active
effective_date: 2026-01-01
knowledge_version: 2026.1
allowed_roles: it_admin,compliance
target_pages: 5
---
FICTION — INTERNAL OPERATIONS ONLY — NO PATIENT DATA — NOT MEDICAL ADVICE

# Security Incident Intake Standard

## Purpose

This standard defines how Information Technology and Compliance personnel open, classify, and route suspected information-security events. Timely intake allows the Security team to preserve useful evidence and apply containment while operational owners continue approved business-continuity work.

## Scope

The standard covers suspected credential exposure, unauthorized account use, malware alerts, lost company technology, insecure data transfer, unexpected administrative changes, and attempts to bypass technical controls. It governs the initial security ticket and handoff. It does not determine employment action, regulatory notice, insurance coverage, or final incident classification.

## Definitions

A **security event** is an observable occurrence that may affect confidentiality, integrity, or availability. A **security incident** is an event that Security has assessed and accepted for managed response. **Discovery** is the time a Northstar worker or monitoring function first recognizes facts that reasonably indicate a possible event. **Containment** is an action intended to limit further exposure or disruption.

## Intake priority

Suspected credential exposure is filed as SEC-P2 within one hour of discovery. The one-hour period is an intake requirement, not a promise that the investigation will finish in that time. When complete facts are unavailable, the reporter opens the ticket with what is known and adds reliable information as it develops.

Examples include a password entered into an imitation sign-in page, an unrecognized MFA approval, credentials found in a public repository, a security key lost with identifying information, or a report that another person used the account. A password change alone does not satisfy the intake requirement.

## Immediate reporter actions

The reporter stops the suspicious activity, avoids deleting messages or files, and contacts the Security channel. If safe, the user disconnects an affected device from ordinary network access but does not power it off unless instructed or there is a physical hazard. Screenshots, message headers, URLs, and approximate times may be useful; secrets and unrelated personal material should not be copied into the ticket.

Urgent threats to physical safety follow emergency procedures first. This standard addresses information-security coordination and does not direct medical or clinical action.

An intake record may be opened by the reporter, Service Desk, monitoring team, or responder. Regardless of origin, the case preserves the earliest reliable discovery time and names the current owner.
[[PAGE]]
# Security Incident Intake Standard — 2

## Required intake fields

The intake coordinator records the reporter, discovery time and time zone, affected account or asset, event description, current operational effect, known locations, actions already taken, and a reliable callback method. The initial record should distinguish confirmed observations from assumptions. If monitoring created the ticket, include the alert source and detection timestamp.

Do not place passwords, active tokens, private keys, recovery codes, full authentication images, or unrestricted log exports in the general intake fields. Use approved evidence storage when Security requests an artifact. A link should describe the item sufficiently for responders without exposing it to everyone who can view the ticket.

## Opening and classification procedure

1. Select the security intake service and locate the affected identity or asset by its unique identifier.
2. Record discovery time before performing optional troubleshooting.
3. Choose the provisional priority based on observed impact and credible risk.
4. Assign SEC-P2 for suspected credential exposure and route it to the Security duty queue.
5. Notify the duty lead through the urgent channel when active misuse or continued exposure is possible.
6. Preserve source messages, logs, or device state according to the responder's direction.
7. Add a factual chronology as new observations are confirmed.

The intake priority may change after triage. A lower final classification does not mean the reporter was wrong to open the case. Conversely, a familiar error message should not be used to downgrade evidence of active unauthorized access.

## Containment notes

Containment notes use event code IR-NOTE-6. Each note states the action, target, operator, authorized time, actual time, result, and any operational consequence. Examples include session revocation, account suspension, device isolation, certificate removal, or blocking a malicious destination.

The note should explain dependencies before a high-impact action. Disabling an account that runs scheduled work may interrupt operations, so the responder coordinates with the system owner when delay does not increase risk. Security authority governs the containment decision during an active threat.

## Communications

Use the case channel designated by the Security duty lead. Do not discuss uncertain attribution in broad chat rooms or forward suspicious content to coworkers for opinions. Operational leaders receive verified status and business-impact information appropriate to their role.
[[PAGE]]
# Security Incident Intake Standard — 3

## Triage

The assigned responder validates the asset or identity, reviews the chronology, and determines whether the event is ongoing. Triage considers the access involved, exposure duration, observed actions, affected services, available logging, and whether another organization controls part of the system. The responder records the rationale for priority changes.

Common early questions include whether the user initiated the activity, which credentials were entered or approved, whether the device is company managed, what network was used, and what changed after the event. Questions should gather operational facts without inviting speculation about motive.

## Evidence preservation

Preserve original messages, relevant headers, authentication events, endpoint alerts, and system timestamps in approved evidence storage. Prefer source exports produced by the responsible platform over copied text. Hashing, collection metadata, or chain-of-custody controls are used when the investigation plan requires them.

Never ask a user to reenact a suspected compromise. Do not browse to a suspicious site to confirm its appearance, reconnect an isolated device merely to collect a screenshot, or reset a credential before Security determines whether existing sessions and tokens need capture.

## Containment coordination

Security selects measures proportionate to the credible risk. Options include revoking sessions, resetting a user password, removing an authenticator, disabling a rule, blocking an address, isolating an endpoint, or suspending an account. The responder confirms success from an authoritative system view and adds IR-NOTE-6.

If a containment step fails, record the error and establish a compensating control. For example, an application-specific account may be blocked while a central identity change propagates. The case stays active until the responder verifies the intended state or formally accepts the residual risk.

## Operational continuity

System owners identify essential nonclinical workflows affected by containment, such as scheduling support, facilities coordination, vendor logistics, or staff communications. They may establish a controlled alternate method with Security approval. Continuity arrangements must not reactivate the compromised path or create shared credentials.

## Transfer to investigation

At the end of intake, the responder records whether the case is accepted as an incident, merged with an existing event, resolved as benign, or transferred for deeper investigation. The disposition includes the evidence location, containment status, remaining owners, next review time, and any required Compliance referral.
[[PAGE]]
# Security Incident Intake Standard — 4

## Relationship to compliance reporting

The security ticket and compliance report serve different purposes. Security intake supports technical triage, evidence collection, and containment. Compliance reporting documents the operational event, required review, approvals, and notification assessment under the applicable compliance policy.

The IT ticket does not replace compliance form NSH-FRM-310. When the event meets the compliance reporting criteria, the responsible operational function submits the signed form within its policy deadline. The security case reference may be attached or cited, subject to access restrictions.

Security staff should not copy restricted technical evidence into the compliance form merely to make both records identical. Compliance receives the facts needed for its assessment and can request controlled access to additional evidence. Completion of one workflow does not close the other automatically.

## Escalation criteria

Notify the Security duty lead immediately for active unauthorized access, exposure of a privileged credential, malware spreading between systems, loss of a device containing corporate access, interference with logs, or a control failure that prevents isolation. Notify the Compliance duty contact when the facts may require formal operational incident review.

Facilities events, workforce concerns, and vendor failures may have separate lead functions. Security remains responsible for the technical event while coordinating with those owners. An event should not be bounced between queues because more than one policy applies.

## Corrections and duplicate cases

If the wrong identity or asset was selected, preserve the original ticket, restrict it if necessary, and create or correct the proper record using the audit-supported process. Explain the linkage without deleting activity. Duplicate tickets are merged only after confirming they describe the same occurrence.

## Information sharing

External statements, vendor notices, law-enforcement contact, and regulatory communications require the designated organizational approval. Intake personnel do not confirm an incident outside the authorized response group. Internally, share the minimum information necessary for containment and continuity.

## Closure checks

Before intake closes, confirm that discovery time, provisional priority, evidence location, containment result, compliance referral, and next owner are present. An unresolved task must have a due time and named role. “User changed password” is not a sufficient closeout when session revocation or exposure review remains incomplete.
[[PAGE]]
# Security Incident Intake Standard — 5

## Roles and responsibilities

Reporters provide timely, factual observations and preserve available source material. The Service Desk routes suspected security matters without conducting an informal investigation. The Security duty lead sets priority, approves containment, and assigns responders. System owners explain dependencies and verify business recovery. Compliance determines whether NSH-FRM-310 and additional review are required.

Identity administrators, endpoint engineers, and application owners execute authorized technical actions. They record results and avoid making unapproved changes outside the incident plan. Communications, Legal, People Operations, Procurement, or Facilities may join when the event affects their responsibilities.

## Recordkeeping

The security case contains intake fields, chronology, classifications, evidence links, IR-NOTE-6 containment entries, decisions, and closure status. Evidence is stored in the approved restricted location rather than attached broadly. Access is limited to roles with an incident-response or oversight need.

Retention follows NSH-COMP-320 and any preservation notice. Case owners must not shorten retention by exporting evidence into a less protected system. When a vendor supplies logs, the record includes the source, collection time, covered time range, and transfer method.

## Training and exercises

Personnel authorized to triage cases complete incident-intake training and periodic exercises. Exercises cover discovery-time capture, SEC-P2 classification, secure evidence handling, containment notes, and compliance handoff. Training scenarios use fictional operational data.

Supervisors review selected cases for timeliness and clarity. Findings may improve templates or coaching, but historical case records remain intact. Material control failures are tracked through the security improvement process.

Periodic metrics include time from discovery to intake, priority changes, containment verification, unresolved ownership, and compliance referrals. Reports use the minimum case detail required for oversight and do not expose restricted evidence to a general audience.

## Related documents

- NSH-IT-240, Multi-Factor Authentication Support Standard
- NSH-IT-520, Service Account Recovery Runbook
- NSH-COMP-310, Incident Reporting and Notification 2026
- NSH-COMP-320, Records Retention Schedule
- NSH-OPS-430, Operational Incident Coordination

## Ownership and revision history

The Director of Information Security owns this standard. Compliance owns its separate reporting requirements; application and infrastructure teams maintain technical response procedures.

| Revision | Effective date | Summary |
| --- | --- | --- |
| 2026.1 | 2026-01-01 | Established one-hour SEC-P2 intake, IR-NOTE-6 containment records, and the compliance-form boundary. |

## Questions

Authorized personnel direct classification questions to the Security duty lead. Compliance questions remain with the Compliance duty contact so a technical responder does not make the reporting determination alone.

