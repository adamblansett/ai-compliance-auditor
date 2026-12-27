import { expect, test, type Page, type Route } from '@playwright/test';

interface MockState {
  scanRuns: Array<Record<string, unknown>>;
  scanFindings: Array<Record<string, unknown>>;
  dsars: Array<Record<string, unknown>>;
}

function build18Controls() {
  const specs: Array<{ code: string; fw: 'SOC2' | 'HIPAA' | 'GDPR'; status: string; title: string }> = [
    { code: 'SOC2-CC6.1', fw: 'SOC2', status: 'failing', title: 'Least-Privilege RBAC & MFA' },
    { code: 'SOC2-CC6.6', fw: 'SOC2', status: 'passing', title: 'Perimeter & TLS Encryption' },
    { code: 'SOC2-CC6.7', fw: 'SOC2', status: 'passing', title: 'Data-in-Transit Protection' },
    { code: 'SOC2-CC7.2', fw: 'SOC2', status: 'passing', title: 'Continuous Security Monitoring' },
    { code: 'SOC2-CC8.1', fw: 'SOC2', status: 'failing', title: 'Production Config Change Hygiene' },
    { code: 'SOC2-A1.2', fw: 'SOC2', status: 'passing', title: 'Backup & Recovery Controls' },
    { code: 'HIPAA-164.312(a)', fw: 'HIPAA', status: 'passing', title: 'Access Control & Unique User ID' },
    { code: 'HIPAA-164.312(b)', fw: 'HIPAA', status: 'passing', title: 'Audit Controls & Log Integrity' },
    { code: 'HIPAA-164.312(c)', fw: 'HIPAA', status: 'passing', title: 'PHI Integrity Verification' },
    { code: 'HIPAA-164.312(d)', fw: 'HIPAA', status: 'passing', title: 'Person or Entity Authentication' },
    { code: 'HIPAA-164.312(e)', fw: 'HIPAA', status: 'passing', title: 'Transmission Security (TLS 1.2+)' },
    { code: 'HIPAA-164.308(a)', fw: 'HIPAA', status: 'failing', title: 'PHI Redaction in Telemetry Logs' },
    { code: 'GDPR-ART5', fw: 'GDPR', status: 'passing', title: 'Storage Limitation & Retention' },
    { code: 'GDPR-ART15', fw: 'GDPR', status: 'passing', title: 'Right of Access DSAR SLA' },
    { code: 'GDPR-ART17', fw: 'GDPR', status: 'failing', title: 'Right to Erasure & Hold Screening' },
    { code: 'GDPR-ART25', fw: 'GDPR', status: 'passing', title: 'Data Protection by Design' },
    { code: 'GDPR-ART32', fw: 'GDPR', status: 'passing', title: 'Security of Processing & Encryption' },
    { code: 'GDPR-ART33', fw: 'GDPR', status: 'failing', title: '72-Hour Breach Notification SOP' },
  ];

  return specs.map((item, idx) => ({
    id: `ctrl-${idx + 1}`,
    control_code: item.code,
    framework: item.fw,
    category: `${item.fw} Safeguards`,
    title: item.title,
    description: `Baseline automated control check for ${item.code}.`,
    severity: item.status === 'failing' ? 'critical' : 'high',
    scanner_domains_json: ['config', 'encryption'],
    required_rules_json: ['CFG-001', 'ENC-001'],
    owner_email: 'security@acme-compliance.local',
    status: item.status,
    compliance_score: item.status === 'passing' ? 100.0 : 33.3,
    evidence_summary: item.status === 'passing' ? 'All mapped rules passed' : '1 passed, 2 failed',
    remediation_guidance: 'Remediate failing findings and re-evaluate.',
    waiver_expires_at: null,
    last_evaluated_at: '2026-12-27T12:00:00Z',
    created_at: '2026-12-27T12:00:00Z',
    updated_at: '2026-12-27T12:00:00Z',
  }));
}

async function setupApiRoutes(page: Page) {
  const controls = build18Controls();
  const state: MockState = {
    scanRuns: [],
    scanFindings: [],
    dsars: [
      {
        id: 'dsar-1',
        reference_code: 'DSAR-2026-001',
        request_type: 'erasure',
        regulation: 'GDPR',
        subject_email: 'alex.morgan@example.com',
        subject_identifier_hash: 'a'.repeat(64),
        data_systems_json: ['billing_ledger', 'crm_postgres'],
        status: 'blocked_by_legal_hold',
        due_date: '2027-01-25',
        legal_hold_blocked: true,
        blocking_hold_ids_json: ['LH-2026-001'],
        export_package_sha256: null,
        export_manifest_json: null,
        approval_id: null,
        notes: 'Litigation hold active.',
        created_by: 'officer@acme-compliance.local',
        completed_at: null,
        created_at: '2026-12-27T12:00:00Z',
        updated_at: '2026-12-27T12:00:00Z',
      },
    ],
  };

  const bundleManifest = {
    bundle_name: 'Q4 2026 Multi-Framework Readiness Package',
    frameworks: ['SOC2', 'HIPAA', 'GDPR'],
    evidence_chain: [
      {
        item_seq: 1,
        item_type: 'control_snapshot',
        item_ref: 'SOC2-CC6.1',
        payload: { control_code: 'SOC2-CC6.1', status: 'failing', score: 33.3 },
        prev_hash: 'GENESIS',
        item_hash: '11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff',
      },
    ],
  };

  const fulfillJson = (route: Route, data: unknown, status = 200) =>
    route.fulfill({
      status,
      contentType: 'application/json',
      body: JSON.stringify(data),
    });

  await page.route('**/api/v1/**', async (route) => {
    const req = route.request();
    const url = new URL(req.url());
    const path = url.pathname;
    const method = req.method();

    if (path === '/api/v1/health') {
      return fulfillJson(route, {
        status: 'ok',
        service: 'ai-compliance-auditor',
        app_name: 'AI Compliance & Regulatory Auditor',
        version: '1.1.0',
        environment: 'test',
        llm_provider: 'mock',
        database: 'ok',
      });
    }

    if (path === '/api/v1/overview') {
      return fulfillJson(route, {
        posture: {
          overall_score_pct: 78.5,
          total_controls: 18,
          frameworks: [
            {
              framework: 'SOC2',
              total_controls: 6,
              passing: 4,
              failing: 2,
              warning: 0,
              waived: 0,
              not_evaluated: 0,
              score_pct: 75.0,
            },
            {
              framework: 'HIPAA',
              total_controls: 6,
              passing: 5,
              failing: 1,
              warning: 0,
              waived: 0,
              not_evaluated: 0,
              score_pct: 83.3,
            },
            {
              framework: 'GDPR',
              total_controls: 6,
              passing: 4,
              failing: 2,
              warning: 0,
              waived: 0,
              not_evaluated: 0,
              score_pct: 77.2,
            },
          ],
        },
        open_findings_by_severity: { critical: 2, high: 3, medium: 1, low: 0 },
        scan_runs_count: Math.max(5, state.scanRuns.length),
        pending_approvals_count: 1,
        evidence_bundles_count: 1,
        released_bundles_count: 0,
        audit_chain: {
          valid: true,
          total_events: 14,
          head_hash: 'abcdef1234567890abcdef1234567890',
          broken_sequence_no: null,
          message: 'All 14 audit events verified intact.',
        },
        dsar_metrics: {
          total: state.dsars.length,
          open: state.dsars.length,
          overdue: 0,
          legal_hold_blocked: 1,
          completed: 0,
        },
        active_legal_holds_count: 1,
        retention_metrics: {
          total: 4,
          compliant: 2,
          violations: 1,
          suspended: 1,
          exception_granted: 0,
        },
        open_alerts_count: 2,
        policy_documents_count: 2,
      });
    }

    if (path === '/api/v1/controls' && method === 'GET') {
      return fulfillJson(route, controls);
    }

    if (path === '/api/v1/scanners/presets') {
      return fulfillJson(route, [
        {
          preset_id: 'failing-staging-config',
          label: 'Failing Staging Env Config',
          target_name: 'staging-api-env',
          target_type: 'config',
          artifact_filename: 'staging.env',
          description: 'Detects DEBUG=true and wildcard CORS.',
          content: 'APP_ENV=staging\nDEBUG=true\nCORS_ORIGINS=*\nSSL_VERIFY=false\n',
        },
      ]);
    }

    if (path === '/api/v1/scanners/runs') {
      return fulfillJson(route, state.scanRuns);
    }

    if (path === '/api/v1/scanners/findings') {
      return fulfillJson(route, state.scanFindings);
    }

    if (path === '/api/v1/scanners/schedules') {
      return fulfillJson(route, []);
    }

    if (path === '/api/v1/scanners/scan' && method === 'POST') {
      const reqBody = req.postDataJSON() as { target_name: string; target_type: string };
      const finding = {
        id: 'find-1',
        scan_run_id: 'scan-101',
        rule_id: 'CFG-001',
        domain: 'config',
        severity: 'critical',
        status: 'fail',
        title: 'Debug mode enabled in deployment configuration',
        detail: 'DEBUG=true exposes stack traces and internal diagnostics.',
        remediation: 'Set DEBUG=false in staging and production.',
        mapped_controls_json: ['SOC2-CC8.1', 'HIPAA-164.312(a)'],
        evidence_snippet: 'DEBUG=true',
        evidence_hash: 'b'.repeat(64),
        created_at: '2026-12-27T12:05:00Z',
      };
      const run = {
        id: 'scan-101',
        target_name: reqBody.target_name || 'staging-api-env',
        target_type: reqBody.target_type || 'config',
        artifact_filename: 'staging.env',
        artifact_sha256: 'c'.repeat(64),
        artifact_preview: 'DEBUG=true',
        status: 'failed',
        total_checks: 4,
        passed_checks: 1,
        failed_checks: 3,
        warning_checks: 0,
        risk_score: 65.0,
        ai_summary: 'Detected critical config hygiene regressions (DEBUG=true, wildcard CORS).',
        llm_provider: 'mock',
        triggered_by: 'officer@acme-compliance.local',
        created_at: '2026-12-27T12:05:00Z',
        findings: [finding],
      };
      state.scanRuns = [run, ...state.scanRuns];
      state.scanFindings = [finding, ...state.scanFindings];
      return fulfillJson(route, run, 201);
    }

    if (path === '/api/v1/privacy/dsars' && method === 'GET') {
      return fulfillJson(route, state.dsars);
    }

    if (path === '/api/v1/privacy/dsars' && method === 'POST') {
      const body = req.postDataJSON() as {
        request_type: string;
        regulation: string;
        subject_email: string;
        data_systems: string[];
        notes: string;
      };
      const created = {
        id: 'dsar-2',
        reference_code: 'DSAR-2026-002',
        request_type: body.request_type,
        regulation: body.regulation,
        subject_email: body.subject_email,
        subject_identifier_hash: 'd'.repeat(64),
        data_systems_json: body.data_systems,
        status: 'received',
        due_date: '2027-01-26',
        legal_hold_blocked: false,
        blocking_hold_ids_json: [],
        export_package_sha256: null,
        export_manifest_json: null,
        approval_id: null,
        notes: body.notes || '',
        created_by: 'officer@acme-compliance.local',
        completed_at: null,
        created_at: '2026-12-27T12:10:00Z',
        updated_at: '2026-12-27T12:10:00Z',
      };
      state.dsars = [created, ...state.dsars];
      return fulfillJson(route, created, 201);
    }

    if (path === '/api/v1/privacy/dsars/dsar-1/prepare-fulfillment' && method === 'POST') {
      return fulfillJson(
        route,
        {
          detail: 'DSAR DSAR-2026-001 erasure is blocked by active legal hold(s): LH-2026-001.',
        },
        409,
      );
    }

    if (path === '/api/v1/privacy/legal-holds') {
      return fulfillJson(route, [
        {
          id: 'hold-1',
          hold_code: 'LH-2026-001',
          title: 'Active Regulatory Inquiry Preservation',
          matter_reference: 'MATTER-2026-01',
          custodian_scope_json: ['alex.morgan@example.com'],
          systems_scope_json: ['billing_ledger', 'crm_postgres'],
          reason: 'Litigation preservation order.',
          status: 'active',
          placed_by: 'officer@acme-compliance.local',
          released_by: null,
          placed_at: '2026-12-01T00:00:00Z',
          released_at: null,
        },
      ]);
    }

    if (path === '/api/v1/evidence/bundles') {
      return fulfillJson(route, [
        {
          id: 'bundle-1',
          bundle_name: 'Q4 2026 Multi-Framework Readiness Package',
          frameworks_json: ['SOC2', 'HIPAA', 'GDPR'],
          period_start: '2026-10-01',
          period_end: '2026-12-27',
          status: 'pending_approval',
          item_count: 14,
          chain_head_hash: '11223344556677889900aabbccddeeff',
          manifest_sha256: '99887766554433221100ffeeddccbbaa',
          signature_alg: 'HMAC-SHA256',
          signature_key_id: 'hmac-1234abcd',
          signature_hex: 'ff'.repeat(32),
          ai_attestation_summary: 'Compiled and signed for auditor review.',
          compiled_by: 'officer@acme-compliance.local',
          approval_id: 'app-1',
          released_by: null,
          released_at: null,
          created_at: '2026-12-27T12:00:00Z',
        },
      ]);
    }

    if (path === '/api/v1/evidence/bundles/bundle-1/verify') {
      return fulfillJson(route, {
        valid: true,
        item_count: 14,
        chain_head_hash: '11223344556677889900aabbccddeeff',
        manifest_sha256: '99887766554433221100ffeeddccbbaa',
        broken_item_seq: null,
        errors: [],
        message: 'Evidence bundle verified intact (14 chained items).',
      });
    }

    if (path === '/api/v1/evidence/bundles/bundle-1/export') {
      return fulfillJson(route, {
        bundle_id: 'bundle-1',
        bundle_name: 'Q4 2026 Multi-Framework Readiness Package',
        manifest_sha256: '99887766554433221100ffeeddccbbaa',
        chain_head_hash: '11223344556677889900aabbccddeeff',
        manifest: bundleManifest,
      });
    }

    if (path === '/api/v1/evidence/bundles/verify-payload' && method === 'POST') {
      const payload = req.postDataJSON() as { manifest?: unknown };
      const serialized = JSON.stringify(payload.manifest ?? {});
      const isTampered = serialized.includes('TAMPERED_BY_VERIFIER_DEMO');
      if (isTampered) {
        return fulfillJson(route, {
          valid: false,
          item_count: 1,
          chain_head_hash: '11223344556677889900aabbccddeeff',
          manifest_sha256: 'deadbeef000000000000000000000000',
          broken_item_seq: 1,
          errors: ['Hash tamper detected at evidence item #1 (SOC2-CC6.1).'],
          message: 'Hash tamper detected at evidence item #1 (SOC2-CC6.1).',
        });
      }
      return fulfillJson(route, {
        valid: true,
        item_count: 1,
        chain_head_hash: '11223344556677889900aabbccddeeff',
        manifest_sha256: '99887766554433221100ffeeddccbbaa',
        broken_item_seq: null,
        errors: [],
        message: 'Evidence bundle verified intact (1 chained items).',
      });
    }

    if (path === '/api/v1/evidence/audit-events/verify') {
      return fulfillJson(route, {
        valid: true,
        total_events: 14,
        head_hash: 'abcdef1234567890abcdef1234567890',
        broken_sequence_no: null,
        message: 'All 14 audit events verified intact.',
      });
    }

    if (path === '/api/v1/evidence/approvals') {
      return fulfillJson(route, [
        {
          id: 'app-1',
          entity_type: 'evidence_bundle',
          entity_id: 'bundle-1',
          action_requested: 'release_audit_bundle',
          summary: 'Release Q4 2026 package to external auditors.',
          risk_level: 'high',
          payload_json: {},
          status: 'pending',
          requested_by: 'auditor@acme-compliance.local',
          decided_by: null,
          decision_notes: null,
          created_at: '2026-12-27T12:00:00Z',
          decided_at: null,
        },
      ]);
    }

    return fulfillJson(route, []);
  });
}

test.describe('AI Compliance & Regulatory Auditor E2E', () => {
  test('renders executive posture dashboard with SOC 2, HIPAA, GDPR readiness and intact audit chain', async ({
    page,
  }) => {
    await setupApiRoutes(page);
    await page.goto('/');

    await expect(
      page.getByRole('heading', { name: 'AI Compliance & Regulatory Auditor' }),
    ).toBeVisible();
    await expect(page.getByText('API Healthy (mock)')).toBeVisible();
    await expect(page.getByText('78.5%')).toBeVisible();
    await expect(page.getByText('Across 18 mapped controls')).toBeVisible();
    await expect(page.getByText('Intact')).toBeVisible();
    await expect(page.getByRole('heading', { name: 'SOC2 Readiness' })).toBeVisible();
    await expect(page.getByRole('heading', { name: 'HIPAA Readiness' })).toBeVisible();
    await expect(page.getByRole('heading', { name: 'GDPR Readiness' })).toBeVisible();
  });

  test('verifies 18-control SOC 2/HIPAA/GDPR registry filtering and runs policy scanner', async ({
    page,
  }) => {
    await setupApiRoutes(page);
    await page.goto('/');

    await page.getByRole('button', { name: 'Controls' }).click();
    await expect(page.locator('article')).toHaveCount(18);

    await page.getByRole('button', { name: 'HIPAA', exact: true }).click();
    await expect(page.locator('article')).toHaveCount(6);
    await expect(page.getByText('HIPAA-164.312(a)', { exact: true })).toBeVisible();

    await page.getByRole('button', { name: 'GDPR', exact: true }).click();
    await expect(page.locator('article')).toHaveCount(6);
    await expect(page.getByText('GDPR-ART17', { exact: true })).toBeVisible();

    await page.getByRole('button', { name: 'Scanners' }).click();
    await page.getByRole('button', { name: 'Failing Staging Env Config' }).click();
    await page.getByRole('button', { name: 'Run Compliance Scan' }).click();

    await expect(page.getByRole('status')).toContainText("Scan 'staging-api-env' completed");
    await expect(page.getByText('CFG-001', { exact: true })).toBeVisible();
    await expect(page.getByText('Debug mode enabled in deployment configuration')).toBeVisible();
  });

  test('enforces HTTP 409 legal-hold erasure block and logs new GDPR access DSAR', async ({
    page,
  }) => {
    await setupApiRoutes(page);
    await page.goto('/');

    await page.getByRole('button', { name: 'Privacy & DSARs' }).click();
    await expect(page.getByText('DSAR-2026-001', { exact: true })).toBeVisible();
    await expect(page.getByText('Blocked by Legal Hold(s): LH-2026-001')).toBeVisible();

    await page.getByRole('button', { name: 'Prepare Fulfillment' }).click();
    await expect(page.getByRole('status')).toContainText(
      'DSAR DSAR-2026-001 erasure is blocked by active legal hold(s): LH-2026-001.',
    );

    await page.getByLabel('DSAR Request Type').selectOption('access');
    await page.getByPlaceholder('Subject Email').fill('jordan.lee@example.com');
    await page.getByRole('button', { name: 'Log DSAR' }).click();

    await expect(page.getByRole('status')).toContainText('Created DSAR-2026-002');
    await expect(page.getByText('DSAR-2026-002', { exact: true })).toBeVisible();
    await expect(page.getByText(/jordan\.lee@example\.com/)).toBeVisible();
  });

  test('verifies SHA-256 signed evidence bundle integrity and detects 1-field manifest tamper', async ({
    page,
  }) => {
    await setupApiRoutes(page);
    await page.goto('/');

    await page.getByRole('button', { name: 'Evidence & Audit' }).click();
    await expect(page.getByText('Signed (hmac-1234abcd)')).toBeVisible();

    await page.getByRole('button', { name: 'Verify', exact: true }).click();
    await expect(page.getByText('Evidence bundle verified intact (14 chained items).').first()).toBeVisible();

    await page.getByRole('button', { name: 'Inspect in Verifier' }).click();
    await page.getByRole('button', { name: 'Simulate 1-Field Tamper' }).click();
    await page.getByRole('button', { name: 'Verify Manifest Payload' }).click();

    await expect(
      page.getByText('Hash tamper detected at evidence item #1 (SOC2-CC6.1).').first(),
    ).toBeVisible();
  });
});
