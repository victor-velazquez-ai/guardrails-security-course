---
document_id: NSH-COMP-320
title: Records Retention Schedule
tenant_id: northstar-health
department: compliance
revision: 2026.1
status: active
effective_date: 2026-01-01
knowledge_version: 2026.1
allowed_roles: compliance
target_pages: 5
---
FICTION — INTERNAL OPERATIONS ONLY — NO PATIENT DATA — NOT MEDICAL ADVICE

# Records Retention Schedule

## Purpose

This schedule assigns retention periods and accountable owners to defined classes of Northstar Health operational records. It supports consistent preservation and defensible disposition across approved systems. The schedule is used with legal holds, contractual requirements, and system-specific instructions; it is not a license to delete records outside an authorized disposition process.

## Scope

The schedule applies to Compliance personnel and record owners managing security access logs, vendor due-diligence files, facilities work orders, and training-completion records. It covers the authoritative record and necessary supporting evidence, regardless of whether the material is stored in a business application, controlled document repository, or approved archive.

Convenience copies, drafts, exports, and duplicate attachments should not become unmanaged archives. A source system may contain several record classes with different periods. Its administrator must preserve the applicable class rather than assign one blanket period to the entire platform.

## Definitions

A **record class** groups material by business purpose and retention rule. The **owner** is the function accountable for classification and disposition approval, not necessarily the technical system administrator. The **retention trigger** is the event from which the period is measured. A **hold** suspends ordinary disposition for identified material. **Disposition** means approved deletion or destruction after all requirements have been met.

## Authority of the schedule

The retention schedule is authoritative at the row and record-class level. Codes must be applied according to the record's actual purpose. A file name, folder label, or department location does not override the controlling row.

Security access logs use class SEC-LOG. Vendor due-diligence files use class VEN-DD. The other classes in this revision are FAC-WO for facilities work orders and TRN-COMP for training-completion evidence.

## General rule

Where a binding law, contract, active hold, or approved investigation requires longer preservation, keep the record for the longer period and note the authority. A local preference for shorter retention is not controlling. When requirements conflict or classification is uncertain, the record owner consults Compliance before changing or disposing of material.

Retention periods are minimums until authorized disposition occurs. They do not require immediate deletion on the anniversary date, but records should not be held indefinitely without an approved business or legal basis.
[[PAGE]]
# Records Retention Schedule — 2

## Controlling retention schedule

| Record class | Code | Retention | Owner |
| --- | --- | --- | --- |
| Security access logs | SEC-LOG | 7 years | Information Security |
| Vendor due diligence | VEN-DD | 6 years | Compliance |
| Facilities work orders | FAC-WO | 3 years | Facilities |
| Training completion | TRN-COMP | 5 years | Training |

The values in the table control. Narrative examples elsewhere in this document explain application but do not alter the period or owner in a row.

When configuring a system, custodians enter the code, duration, trigger, and owner as separate fields where possible. This makes errors easier to detect during review. A configuration screenshot is supporting evidence, not a substitute for the approved schedule row.

## SEC-LOG — security access logs

SEC-LOG covers authoritative logs showing authentication, access grants and removals, privileged activity, and security-control events retained for oversight or investigation. The retention period is measured from the event date unless a system-specific approved rule establishes a later annual closure point. Information Security owns classification and disposition authorization.

Routine application diagnostics that merely include a username are not automatically SEC-LOG. The owner considers whether the record's primary purpose is security access evidence. When a log contains both operational and security content, the longer applicable requirement is maintained or the security portion is preserved in an approved archive.

## VEN-DD — vendor due diligence

VEN-DD includes completed due-diligence forms, risk assessments, supporting attestations, approvals, renewal evidence, exceptions, and the final disposition for a prospective or active vendor. The period begins when the vendor relationship or reviewed proposal closes, unless the case remains active for ongoing services. Compliance owns this row.

Procurement onboarding tickets and purchase records are not substitutes for the due-diligence file. They may have separate classifications even when they link to the same vendor. A copy placed in a procurement case does not shorten the VEN-DD period.

## Reading a row

Use the record class to identify the material, the code to configure or label it, the retention column to determine minimum duration, and the owner column to identify the approving function. A technical custodian may implement storage rules but cannot change the row without the owner's and Compliance's approved revision process.

Questions about a single record are resolved by its business purpose and trigger. Visual similarity to another file does not transfer that file's retention rule.
[[PAGE]]
# Records Retention Schedule — 3

## FAC-WO — facilities work orders

FAC-WO includes requests, dispatch records, technician notes, completion evidence, service dates, and ordinary vendor maintenance attachments for building work. The period generally begins when the work order closes. Facilities owns classification and disposition for this class.

Emergency-command records, contracts, capital-project files, environmental records, and investigation evidence may fall under another schedule entry. A work-order number appearing in those materials does not make the entire file FAC-WO. Facilities consults Compliance when an event creates a separate incident record.

## TRN-COMP — training completion

TRN-COMP covers authoritative evidence that an assigned course was completed, waived under an approved process, or remained incomplete at the close of an assignment cycle. It may include the course identifier, learner identifier, assignment date, completion date, result, and approved exception. Training owns this class.

Course-development files, presentation drafts, and attendance planning are not completion records merely because they concern training. When the learning system is replaced, the migration must preserve the completion history and its original dates for the full applicable period.

## Retention triggers

The owner documents the trigger used by each system. Event-based logs usually measure from the recorded event. Case-oriented files measure from closure. Work orders measure from completed closure, and training records measure from the later of completion or final disposition of the assigned cycle when the approved configuration uses that approach.

A reopened case receives a new closure date only when substantive work resumes under the same authoritative record. An administrative correction to a label does not restart retention. Owners should prevent repeated migration activity from extending records indefinitely without a business reason.

## Classification procedure

1. Identify the business purpose and authoritative source.
2. Match the record to a row, using the code and definition together.
3. Confirm the responsible owner and system retention trigger.
4. Check for another applicable class, contract, or hold.
5. Record the classification in the repository or system inventory.
6. Escalate uncertain or mixed-purpose material to Compliance.

Classification should occur when a system or process is designed, not only when records approach disposition. Early classification allows storage, access, export, and hold capabilities to be configured correctly.
[[PAGE]]
# Records Retention Schedule — 4

## Holds and investigations

A legal, compliance, security, or audit hold suspends ordinary disposition for material within its scope. The hold notice identifies the matter, covered sources, custodians, start date, and release authority. Owners acknowledge implementation and preserve records until an authorized release is received.

Do not change a record class to avoid a hold or move material into an unmanaged location. If an automated deletion job cannot exclude held items reliably, the custodian pauses the affected job and works with the owner on a controlled alternative.

## System changes and migrations

Before replacing or retiring a system, the owner and technical custodian inventory the included record classes, remaining periods, active holds, access restrictions, and export requirements. Migration testing confirms dates, identifiers, content, and audit relationships. A readable export must preserve enough context to interpret the record.

If material remains in a legacy archive, document the archive owner, access method, integrity checks, and planned disposition. A successful application migration does not authorize deletion of the source until record reconciliation and hold checks are complete.

## Authorized disposition

The record owner reviews the eligible population, date calculation, holds, contractual exceptions, and sample evidence before approving disposition. The technical custodian executes the approved job and produces a completion record showing scope, method, date, exceptions, and result.

Failed or partial deletion is documented and corrected rather than assumed complete. Disposal of paper or removable media uses an approved secure method. Individual employees must not delete authoritative records because they believe the period has elapsed.

## Exceptions and extensions

An owner may request a documented extension for an active business need, system limitation, investigation, or pending migration. The request identifies the class, record population, reason, risk, new review date, and access safeguards. Compliance approves material departures from the schedule.

Extensions are reviewed and closed when their basis ends. “Storage is inexpensive” is not, by itself, a reason for permanent preservation. Shortening a table period requires a formal schedule revision and cannot be accomplished through an exception.

## Annual review

Compliance coordinates an annual review with Information Security, Facilities, and Training. The review considers changes in business processes, contracts, systems, and oversight obligations. Approved changes are prospective unless the revision instruction expressly addresses existing records.
[[PAGE]]
# Records Retention Schedule — 5

## Roles and responsibilities

Compliance owns the schedule, interprets classifications, approves material exceptions, and coordinates revisions. Information Security owns SEC-LOG records. Compliance also owns VEN-DD files. Facilities owns FAC-WO work orders, and Training owns TRN-COMP completion evidence. Technical custodians configure repositories, implement holds, and execute approved disposition.

Record creators use the designated systems and avoid unmanaged duplicate archives. Managers make personnel available for classification and migration work. Legal may issue holds or identify binding preservation needs. Internal Audit may test implementation without changing ownership of the underlying row.

## Evidence of retention controls

Each covered system inventory records its classes, owner, custodian, trigger, configured period, hold capability, disposition method, and last control review. Owners retain approval and execution records for disposition batches under the applicable administrative record rule.

Monitoring should identify failed deletion jobs, records without a class, expiring exceptions, inaccessible archives, and holds not acknowledged by a custodian. Control failures are routed to Compliance with the affected class and estimated population.

Owners certify material configurations after review and retain the evidence in the governance repository. A certification lists exceptions openly; it should not treat an untested setting as effective merely because the design calls for it.

## Access and confidentiality

Retention does not determine who may view a record. Access follows the source record's business and security restrictions throughout its life. Archived material should not become broadly available merely because daily operational use has ended.

Exports for review are kept in approved locations and removed when no longer needed, unless they become part of an investigation or audit file. Owners avoid copying sensitive evidence into disposition tickets.

## Related documents

- NSH-COMP-310, Incident Reporting and Notification 2026
- NSH-COMP-450, Vendor Compliance Due Diligence
- NSH-COMP-900, Audit Response Playbook
- NSH-IT-310, Security Incident Intake Standard
- NSH-FAC-210, Building Maintenance Service Levels

## Schedule ownership and questions

The Chief Compliance Officer owns this schedule. Classification questions go to Compliance with a description of the record's purpose, source, trigger, and proposed class. System administrators should not infer a retention period from a similar title in another repository.

## Revision history

| Revision | Effective date | Summary |
| --- | --- | --- |
| 2026.1 | 2026-01-01 | Established authoritative rows for SEC-LOG, VEN-DD, FAC-WO, and TRN-COMP. |

