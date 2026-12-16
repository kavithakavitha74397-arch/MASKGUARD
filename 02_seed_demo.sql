-- Fictional-only demo seed for the nine-table MASKGUARD schema.
-- Identifiers are intentionally invalid/test-only; email uses reserved .test.
-- Apply 01_schema_safe.sql first on an empty demo database.
-- Re-running this file skips conflicting rows and never overwrites records.

BEGIN;

INSERT INTO "branches" (
    "branch_code", "ifsc", "branch_nm", "addr", "city", "state", "pincode",
    "branch_phone", "branch_email", "region", "opened_on"
) VALUES
    ('DMO001', 'DEMO0000001', 'Synthetic Demo Branch North', '1 Example Way', 'Demo City', 'Demo State', '000000', '0000000000', 'branch.north@example.test', 'NORTH', '2010-01-15'),
    ('DMO002', 'DEMO0000002', 'Synthetic Demo Branch Central', '2 Example Way', 'Demo City', 'Demo State', '000000', '0000000000', 'branch.central@example.test', 'CENTRAL', '2012-06-01'),
    ('DMO003', 'DEMO0000003', 'Synthetic Demo Branch South', '3 Example Way', 'Demo City', 'Demo State', '000000', '0000000000', 'branch.south@example.test', 'SOUTH', '2015-09-20')
ON CONFLICT DO NOTHING;

INSERT INTO "customers" (
    "customer_id", "cust_nm", "gender", "dob_dt", "mob_no", "emailid", "addr_line1",
    "addr_line2", "city", "state", "pincode", "pita_nm", "alt_mob", "occupation",
    "segment", "risk_cat", "home_branch", "customer_since", "preferred_lang", "last_login_ts"
) VALUES
    ('SYN-C-001', 'Demo Customer 01', 'F', '1988-03-14', '0000000001', 'demo.customer01@example.test', '101 Synthetic Street', 'Unit 01', 'Demo City', 'Demo State', '000000', 'Demo Parent 01', '0000000101', 'Synthetic analyst', 'RETAIL', 'LOW', 'DMO001', '2020-01-10', 'EN', '2025-01-10 09:15:00'),
    ('SYN-C-002', 'Demo Customer 02', 'M', '1991-07-22', '0000000002', 'demo.customer02@example.test', '102 Synthetic Street', NULL, 'Demo City', 'Demo State', '000000', 'Demo Parent 02', '0000000102', 'Synthetic teacher', 'RETAIL', 'MEDIUM', 'DMO001', '2021-04-18', 'EN', '2025-01-11 10:20:00'),
    ('SYN-C-003', 'Demo Customer 03', 'X', '1984-11-05', '0000000003', 'demo.customer03@example.test', '103 Synthetic Street', 'Unit 03', 'Sampletown', 'Demo State', '000000', 'Demo Parent 03', '0000000103', 'Synthetic designer', 'PREMIER', 'LOW', 'DMO002', '2019-08-02', 'EN', '2025-01-12 11:25:00'),
    ('SYN-C-004', 'Demo Customer 04', 'F', '1995-02-28', '0000000004', 'demo.customer04@example.test', '104 Synthetic Street', NULL, 'Sampletown', 'Demo State', '000000', 'Demo Parent 04', '0000000104', 'Synthetic engineer', 'RETAIL', 'HIGH', 'DMO002', '2022-02-14', 'EN', '2025-01-13 12:30:00'),
    ('SYN-C-005', 'Demo Customer 05', 'M', '1982-09-09', '0000000005', 'demo.customer05@example.test', '105 Synthetic Street', 'Unit 05', 'Exampleton', 'Demo State', '000000', 'Demo Parent 05', '0000000105', 'Synthetic consultant', 'PREMIER', 'MEDIUM', 'DMO003', '2018-05-30', 'EN', '2025-01-14 13:35:00'),
    ('SYN-C-006', 'Demo Customer 06', 'F', '1998-12-17', '0000000006', 'demo.customer06@example.test', '106 Synthetic Street', NULL, 'Exampleton', 'Demo State', '000000', 'Demo Parent 06', '0000000106', 'Synthetic student', 'RETAIL', 'LOW', 'DMO003', '2023-03-01', 'EN', '2025-01-15 14:40:00')
ON CONFLICT DO NOTHING;

INSERT INTO "accounts" (
    "account_no", "customer_id", "branch_code", "ifsc", "acct_type", "curr_bal",
    "open_dt", "acct_status", "nominee_nm", "nominee_rel", "od_limit_inr",
    "int_rate_pct", "extra_info", "last_txn_dt"
) VALUES
    ('SYN-AC-001', 'SYN-C-001', 'DMO001', 'DEMO0000001', 'SAVINGS', 125000.50, '2020-01-10', 'ACTIVE', 'Demo Nominee 01', 'RELATIVE', NULL, 3.50, 'Fictional demo account', '2025-01-10'),
    ('SYN-AC-002', 'SYN-C-001', 'DMO001', 'DEMO0000001', 'CURRENT', 48200.00, '2021-02-12', 'ACTIVE', 'Demo Nominee 01', 'RELATIVE', 10000.00, 0.00, 'Fictional demo account', '2025-01-09'),
    ('SYN-AC-003', 'SYN-C-002', 'DMO001', 'DEMO0000001', 'SAVINGS', 80450.25, '2021-04-18', 'ACTIVE', 'Demo Nominee 02', 'RELATIVE', NULL, 3.25, 'Fictional demo account', '2025-01-11'),
    ('SYN-AC-004', 'SYN-C-003', 'DMO002', 'DEMO0000002', 'SAVINGS', 250000.00, '2019-08-02', 'ACTIVE', 'Demo Nominee 03', 'RELATIVE', NULL, 3.75, 'Fictional demo account', '2025-01-12'),
    ('SYN-AC-005', 'SYN-C-004', 'DMO002', 'DEMO0000002', 'CURRENT', 16200.75, '2022-02-14', 'ACTIVE', 'Demo Nominee 04', 'RELATIVE', 5000.00, 0.00, 'Fictional demo account', '2025-01-13'),
    ('SYN-AC-006', 'SYN-C-005', 'DMO003', 'DEMO0000003', 'SAVINGS', 91500.00, '2018-05-30', 'ACTIVE', 'Demo Nominee 05', 'RELATIVE', NULL, 3.50, 'Fictional demo account', '2025-01-14'),
    ('SYN-AC-007', 'SYN-C-006', 'DMO003', 'DEMO0000003', 'SAVINGS', 7300.10, '2023-03-01', 'ACTIVE', 'Demo Nominee 06', 'RELATIVE', NULL, 3.00, 'Fictional demo account', '2025-01-15'),
    ('SYN-AC-008', 'SYN-C-006', 'DMO003', 'DEMO0000003', 'FIXED', 50000.00, '2023-04-01', 'ACTIVE', 'Demo Nominee 06', 'RELATIVE', NULL, 6.25, 'Fictional demo account', '2025-01-08')
ON CONFLICT DO NOTHING;

INSERT INTO "cards" (
    "CARD_REF", "CUSTOMER_ID", "LINKED_ACCT", "CARD_NO", "CARD_NETWORK", "CARD_TYPE",
    "CARD_VARIANT", "NAME_ON_CARD", "EXP_MM", "EXP_YYYY", "CREDIT_LIMIT",
    "OUTSTANDING_AMT", "CARD_STATUS", "ISSUED_ON"
) VALUES
    ('SYN-CARD-001', 'SYN-C-001', 'SYN-AC-001', '0000000000000001', 'DEMO', 'DEBIT', 'BASIC', 'DEMO CUSTOMER 01', 1, 2030, NULL, 0.00, 'ACTIVE', '2021-01-15'),
    ('SYN-CARD-002', 'SYN-C-001', 'SYN-AC-002', '0000000000000002', 'DEMO', 'CREDIT', 'STANDARD', 'DEMO CUSTOMER 01', 2, 2030, 100000.00, 1250.00, 'ACTIVE', '2022-03-20'),
    ('SYN-CARD-003', 'SYN-C-002', 'SYN-AC-003', '0000000000000003', 'DEMO', 'DEBIT', 'BASIC', 'DEMO CUSTOMER 02', 3, 2031, NULL, 0.00, 'ACTIVE', '2022-04-18'),
    ('SYN-CARD-004', 'SYN-C-003', 'SYN-AC-004', '0000000000000004', 'DEMO', 'CREDIT', 'PREMIUM', 'DEMO CUSTOMER 03', 4, 2031, 250000.00, 3400.00, 'ACTIVE', '2020-08-02'),
    ('SYN-CARD-005', 'SYN-C-005', 'SYN-AC-006', '0000000000000005', 'DEMO', 'DEBIT', 'BASIC', 'DEMO CUSTOMER 05', 5, 2032, NULL, 0.00, 'ACTIVE', '2019-05-30'),
    ('SYN-CARD-006', 'SYN-C-006', 'SYN-AC-007', '0000000000000006', 'DEMO', 'CREDIT', 'STANDARD', 'DEMO CUSTOMER 06', 6, 2032, 50000.00, 700.00, 'ACTIVE', '2024-03-01')
ON CONFLICT DO NOTHING;

INSERT INTO "transactions" (
    "txn_id", "account_no", "txn_ts", "amount_inr", "dr_cr", "channel", "counterparty",
    "narration", "ref_no", "rrn", "bal_after", "txn_status"
) VALUES
    ('SYN-TX-0001', 'SYN-AC-001', '2025-01-10 10:05:00', 1250.00, 'DR', 'UPI', 'Synthetic Demo Merchant 01', 'Fictional demo purchase', 'SYN-REF-0001', 'SYN-RRN-0001', 123750.50, 'SUCCESS'),
    ('SYN-TX-0002', 'SYN-AC-001', '2025-01-10 12:15:00', 5000.00, 'CR', 'NEFT', 'Synthetic Demo Payer 01', 'Fictional demo credit', 'SYN-REF-0002', 'SYN-RRN-0002', 128750.50, 'SUCCESS'),
    ('SYN-TX-0003', 'SYN-AC-002', '2025-01-09 09:20:00', 800.00, 'DR', 'CARD', 'Synthetic Demo Merchant 02', 'Fictional card purchase', 'SYN-REF-0003', 'SYN-RRN-0003', 47400.00, 'SUCCESS'),
    ('SYN-TX-0004', 'SYN-AC-002', '2025-01-09 16:40:00', 1200.00, 'CR', 'NEFT', 'Synthetic Demo Payer 02', 'Fictional demo credit', 'SYN-REF-0004', 'SYN-RRN-0004', 48600.00, 'SUCCESS'),
    ('SYN-TX-0005', 'SYN-AC-003', '2025-01-11 11:10:00', 450.00, 'DR', 'UPI', 'Synthetic Demo Merchant 03', 'Fictional demo purchase', 'SYN-REF-0005', 'SYN-RRN-0005', 80000.25, 'SUCCESS'),
    ('SYN-TX-0006', 'SYN-AC-003', '2025-01-11 18:25:00', 900.00, 'DR', 'ATM', 'Synthetic Demo ATM 01', 'Fictional demo cash withdrawal', 'SYN-REF-0006', 'SYN-RRN-0006', 79100.25, 'SUCCESS'),
    ('SYN-TX-0007', 'SYN-AC-004', '2025-01-12 08:35:00', 2500.00, 'DR', 'CARD', 'Synthetic Demo Merchant 04', 'Fictional demo purchase', 'SYN-REF-0007', 'SYN-RRN-0007', 247500.00, 'SUCCESS'),
    ('SYN-TX-0008', 'SYN-AC-004', '2025-01-12 15:55:00', 10000.00, 'CR', 'NEFT', 'Synthetic Demo Payer 03', 'Fictional demo credit', 'SYN-REF-0008', 'SYN-RRN-0008', 257500.00, 'SUCCESS'),
    ('SYN-TX-0009', 'SYN-AC-005', '2025-01-13 10:45:00', 300.00, 'DR', 'UPI', 'Synthetic Demo Merchant 05', 'Fictional demo purchase', 'SYN-REF-0009', 'SYN-RRN-0009', 15900.75, 'SUCCESS'),
    ('SYN-TX-0010', 'SYN-AC-005', '2025-01-13 17:05:00', 2000.00, 'CR', 'NEFT', 'Synthetic Demo Payer 04', 'Fictional demo credit', 'SYN-REF-0010', 'SYN-RRN-0010', 17900.75, 'SUCCESS'),
    ('SYN-TX-0011', 'SYN-AC-006', '2025-01-14 09:30:00', 725.00, 'DR', 'CARD', 'Synthetic Demo Merchant 06', 'Fictional demo purchase', 'SYN-REF-0011', 'SYN-RRN-0011', 90775.00, 'SUCCESS'),
    ('SYN-TX-0012', 'SYN-AC-006', '2025-01-14 19:15:00', 1500.00, 'CR', 'NEFT', 'Synthetic Demo Payer 05', 'Fictional demo credit', 'SYN-REF-0012', 'SYN-RRN-0012', 92275.00, 'SUCCESS'),
    ('SYN-TX-0013', 'SYN-AC-007', '2025-01-15 11:50:00', 125.00, 'DR', 'UPI', 'Synthetic Demo Merchant 07', 'Fictional demo purchase', 'SYN-REF-0013', 'SYN-RRN-0013', 7175.10, 'SUCCESS'),
    ('SYN-TX-0014', 'SYN-AC-007', '2025-01-15 20:10:00', 250.00, 'CR', 'NEFT', 'Synthetic Demo Payer 06', 'Fictional demo credit', 'SYN-REF-0014', 'SYN-RRN-0014', 7425.10, 'SUCCESS'),
    ('SYN-TX-0015', 'SYN-AC-008', '2025-01-08 14:00:00', 50000.00, 'CR', 'BRANCH', 'Synthetic Demo Deposit', 'Fictional fixed deposit opening', 'SYN-REF-0015', 'SYN-RRN-0015', 50000.00, 'SUCCESS'),
    ('SYN-TX-0016', 'SYN-AC-001', '2025-01-16 07:30:00', 75.00, 'DR', 'UPI', 'Synthetic Demo Merchant 08', 'Fictional demo purchase', 'SYN-REF-0016', 'SYN-RRN-0016', 128675.50, 'PENDING')
ON CONFLICT DO NOTHING;

INSERT INTO "support_tickets" (
    "ticket_id", "customer_id", "created_ts", "channel", "category", "priority",
    "ticket_text", "notes", "status", "resolved_ts", "assigned_to"
) VALUES
    ('SYN-TK-0001', 'SYN-C-001', '2025-01-10 08:00:00', 'WEB', 'CARD_HELP', 'LOW', 'Synthetic demo ticket: card delivery status inquiry.', 'Fictional note: delivery details checked.', 'CLOSED', '2025-01-10 09:00:00', 'DEMO-AGENT-01'),
    ('SYN-TK-0002', 'SYN-C-002', '2025-01-11 09:10:00', 'PHONE', 'ACCOUNT_HELP', 'MEDIUM', 'Synthetic demo ticket: statement access question.', 'Fictional note: steps provided.', 'CLOSED', '2025-01-11 10:00:00', 'DEMO-AGENT-02'),
    ('SYN-TK-0003', 'SYN-C-003', '2025-01-12 10:20:00', 'WEB', 'CARD_HELP', 'HIGH', 'Synthetic demo ticket: card replacement request.', 'Fictional note: replacement process explained.', 'OPEN', NULL, 'DEMO-AGENT-01'),
    ('SYN-TK-0004', 'SYN-C-004', '2025-01-13 11:30:00', 'BRANCH', 'LOAN_HELP', 'LOW', 'Synthetic demo ticket: loan application status question.', 'Fictional note: status review requested.', 'OPEN', NULL, 'DEMO-AGENT-03'),
    ('SYN-TK-0005', 'SYN-C-005', '2025-01-14 12:40:00', 'WEB', 'PAYMENT_HELP', 'MEDIUM', 'Synthetic demo ticket: payment confirmation question.', 'Fictional note: reference checked.', 'CLOSED', '2025-01-14 14:00:00', 'DEMO-AGENT-02'),
    ('SYN-TK-0006', 'SYN-C-006', '2025-01-15 13:50:00', 'PHONE', 'ACCOUNT_HELP', 'LOW', 'Synthetic demo ticket: account feature question.', 'Fictional note: help article shared.', 'CLOSED', '2025-01-15 14:20:00', 'DEMO-AGENT-01'),
    ('SYN-TK-0007', NULL, '2025-01-16 14:10:00', 'WEB', 'GENERAL', 'LOW', 'Synthetic demo ticket: general service question.', 'Fictional note: awaiting additional details.', 'OPEN', NULL, 'DEMO-AGENT-03'),
    ('SYN-TK-0008', 'SYN-C-001', '2025-01-17 15:25:00', 'BRANCH', 'PAYMENT_HELP', 'HIGH', 'Synthetic demo ticket: transfer review request.', 'Fictional note: review remains open.', 'OPEN', NULL, 'DEMO-AGENT-02')
ON CONFLICT DO NOTHING;

INSERT INTO "kyc_records" (
    "kyc_id", "customer_id", "pan_no", "aadhaar_no", "ovd_type", "kyc_status", "kyc_mode",
    "verified_on", "verified_by", "next_review_dt", "kyc_meta"
) VALUES
    ('SYN-KYC-001', 'SYN-C-001', 'AAAAA0000A', '000000000000', 'DEMO_ID', 'VERIFIED', 'DIGITAL', '2024-01-10', 'SYN-OP-01', '2026-01-10', '{"synthetic": true, "source": "demo seed"}'::jsonb),
    ('SYN-KYC-002', 'SYN-C-002', 'BBBBB0000B', '000000000000', 'DEMO_ID', 'PENDING', 'BRANCH', '2024-04-18', 'SYN-OP-02', '2026-04-18', '{"synthetic": true, "source": "demo seed"}'::jsonb),
    ('SYN-KYC-003', 'SYN-C-004', 'CCCCC0000C', '000000000000', 'DEMO_ID', 'VERIFIED', 'DIGITAL', '2024-02-14', 'SYN-OP-01', '2026-02-14', '{"synthetic": true, "source": "demo seed"}'::jsonb),
    ('SYN-KYC-004', 'SYN-C-006', 'DDDDD0000D', '000000000000', 'DEMO_ID', 'REVIEW', 'BRANCH', '2024-03-01', 'SYN-OP-03', '2026-03-01', '{"synthetic": true, "source": "demo seed"}'::jsonb)
ON CONFLICT DO NOTHING;

INSERT INTO "international_customers" (
    "customer_id", "ssn", "us_addr", "us_city", "us_state", "us_zip", "us_phone",
    "residency_status", "fatca_flag", "tax_form", "tin_country", "fatca_reported_on"
) VALUES
    ('SYN-C-005', '000-00-0000', '5 Fictional Avenue', 'Sampletown', 'ZZ', '00000', '+1-202-555-0101', 'DEMO', 'Y', 'W-9', 'US', '2024-06-01'),
    ('SYN-C-006', '000-00-0000', '6 Fictional Avenue', 'Exampleton', 'ZZ', '00000', '+1-202-555-0102', 'DEMO', 'N', 'W-8BEN', 'US', '2024-07-01')
ON CONFLICT DO NOTHING;

INSERT INTO "loan_applications" (
    "app_id", "customer_id", "loan_type", "applied_on", "amt_requested_inr", "tenure_mths",
    "declared_income_inr", "employer_nm", "emp_type", "credit_score", "decision",
    "sanctioned_amt_inr", "roi_pct", "col_7", "remarks"
) VALUES
    ('SYN-LN-001', 'SYN-C-001', 'HOME', '2024-02-12', 2500000.00, 180, 900000.00, 'Example Employer 01', 'SALARIED', 720, 'APPROVED', 2200000.00, 8.50, 'SYNTHETIC', 'Fictional demo application.'),
    ('SYN-LN-002', 'SYN-C-003', 'AUTO', '2024-05-20', 850000.00, 60, 720000.00, 'Example Employer 02', 'SALARIED', 690, 'REVIEW', NULL, NULL, 'SYNTHETIC', 'Fictional demo application.'),
    ('SYN-LN-003', 'SYN-C-004', 'EDUCATION', '2024-08-03', 450000.00, 48, 360000.00, 'Example Employer 03', 'CONTRACT', 650, 'PENDING', NULL, NULL, 'SYNTHETIC', 'Fictional demo application.'),
    ('SYN-LN-004', 'SYN-C-006', 'PERSONAL', '2024-10-16', 125000.00, 24, 240000.00, 'Example Employer 04', 'STUDENT', 610, 'DECLINED', NULL, NULL, 'SYNTHETIC', 'Fictional demo application.')
ON CONFLICT DO NOTHING;

COMMIT;
