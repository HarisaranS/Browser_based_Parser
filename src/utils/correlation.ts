import type { ForensicFinding } from '../types';

function safeRandomId(): string {
  try {
    return crypto.randomUUID();
  } catch {
    return 'xxxx-xxxx-xxxx-xxxx'.replace(/x/g, () => Math.floor(Math.random() * 16).toString(16));
  }
}

export interface CorrelationResult {
  id: string;
  title: string;
  description: string;
  findings: string[];
  confidence: number;
  severity: 'critical' | 'high' | 'medium' | 'low';
  mitreTags: string[];
  type: 'execution-chain' | 'persistence' | 'lateral-movement' | 'defense-evasion' | 'credential-access';
}

export function correlateFindings(findings: ForensicFinding[]): CorrelationResult[] {
  const results: CorrelationResult[] = [];

  const byType = findings.reduce((acc, f) => {
    if (!acc[f.artifactType]) acc[f.artifactType] = [];
    acc[f.artifactType].push(f);
    return acc;
  }, {} as Record<string, ForensicFinding[]>);

  const criticalFindings = findings.filter((f) => f.severity === 'critical');
  const highFindings = findings.filter((f) => f.severity === 'high');

  if (criticalFindings.length >= 2) {
    const executionFindings = criticalFindings.filter((f) =>
      f.extractedField.includes('Event ID 4688') ||
      f.extractedField.includes('Event ID 7045') ||
      f.extractedField.includes('Event ID 4698') ||
      f.forensicSignificance.includes('PROCESS CREATION') ||
      f.forensicSignificance.includes('SERVICE INSTALLED')
    );

    if (executionFindings.length >= 2) {
      results.push({
        id: safeRandomId(),
        title: 'Multi-Vector Execution Chain Detected',
        description: `${executionFindings.length} critical execution-related events detected. This pattern suggests coordinated malicious activity across multiple system mechanisms.`,
        findings: executionFindings.map((f) => f.id),
        confidence: 0.85,
        severity: 'critical',
        mitreTags: ['T1059', 'T1543', 'T1569'],
        type: 'execution-chain',
      });
    }
  }

  const registryPersistence = findings.filter((f) =>
    f.artifactType === 'registry' && (
      f.extractedField.includes('Value:') &&
      (f.value.toLowerCase().includes('.exe') || f.value.toLowerCase().includes('cmd') || f.value.toLowerCase().includes('powershell'))
    )
  );

  if (registryPersistence.length > 0) {
    const runKeyFindings = registryPersistence.filter((f) =>
      f.value.toLowerCase().includes('run') || f.value.toLowerCase().includes('startup')
    );
    if (runKeyFindings.length > 0) {
      results.push({
        id: safeRandomId(),
        title: 'Registry Persistence Mechanism Detected',
        description: `${runKeyFindings.length} executable reference(s) found in auto-run registry keys. Strong indicator of persistence mechanism.`,
        findings: runKeyFindings.map((f) => f.id),
        confidence: 0.90,
        severity: 'critical',
        mitreTags: ['T1112', 'T1543'],
        type: 'persistence',
      });
    }
  }

  const prefetchFindings = byType.prefetch || [];
  const evtxFindings = byType.evtx || [];
  const registryFindings = byType.registry || [];

  if (prefetchFindings.length > 0 && evtxFindings.length > 0) {
    const exeNames = prefetchFindings
      .filter((f) => f.extractedField === 'Executable Name')
      .map((f) => f.value.toLowerCase());

    const processEvents = evtxFindings.filter((f) =>
      f.extractedField.includes('Event ID 4688')
    );

    const correlated = processEvents.filter((pe) => {
      const exe = exeNames.find((name) => pe.value.toLowerCase().includes(name));
      return !!exe;
    });

    if (correlated.length > 0) {
      results.push({
        id: safeRandomId(),
        title: 'Cross-Artifact Correlation: Prefetch ↔ Event Log',
        description: `Prefetch files corroborate Event Log entries. ${correlated.length} execution event(s) match Prefetch artifacts, confirming program execution.`,
        findings: [...correlated.map((f) => f.id), ...prefetchFindings.slice(0, 3).map((f) => f.id)],
        confidence: 0.95,
        severity: 'high',
        mitreTags: ['T1082'],
        type: 'execution-chain',
      });
    }
  }

  const failedLogons = evtxFindings.filter((f) =>
    f.extractedField.includes('Event ID 4625')
  );

  if (failedLogons.length >= 3) {
    results.push({
      id: safeRandomId(),
      title: 'Possible Brute Force Attack Detected',
      description: `${failedLogons.length} failed logon events detected (Event ID 4625). This pattern is consistent with credential brute forcing or password spraying.`,
      findings: failedLogons.map((f) => f.id),
      confidence: 0.80,
      severity: 'critical',
      mitreTags: ['T1078', 'T1110'],
      type: 'credential-access',
    });
  }

  const serviceInstalls = evtxFindings.filter((f) =>
    f.extractedField.includes('Event ID 7045')
  );

  if (serviceInstalls.length > 0) {
    results.push({
      id: safeRandomId(),
      title: 'Windows Service Installation Detected',
      description: `${serviceInstalls.length} new Windows service(s) installed. Services are a common persistence mechanism used by adversaries.`,
      findings: serviceInstalls.map((f) => f.id),
      confidence: 0.85,
      severity: 'critical',
      mitreTags: ['T1543.003', 'T1569'],
      type: 'persistence',
    });
  }

  const accountCreations = evtxFindings.filter((f) =>
    f.extractedField.includes('Event ID 4720')
  );

  if (accountCreations.length > 0) {
    results.push({
      id: safeRandomId(),
      title: 'New Account Creation Detected',
      description: `${accountCreations.length} new account(s) created. Unauthorized account creation may indicate persistence or privilege escalation.`,
      findings: accountCreations.map((f) => f.id),
      confidence: 0.80,
      severity: 'high',
      mitreTags: ['T1136', 'T1098'],
      type: 'persistence',
    });
  }

  const scheduledTasks = evtxFindings.filter((f) =>
    f.extractedField.includes('Event ID 4698')
  );

  if (scheduledTasks.length > 0) {
    results.push({
      id: safeRandomId(),
      title: 'Scheduled Task Creation Detected',
      description: `${scheduledTasks.length} scheduled task(s) created. Tasks can execute payloads at specified intervals.`,
      findings: scheduledTasks.map((f) => f.id),
      confidence: 0.85,
      severity: 'critical',
      mitreTags: ['T1053', 'T1053.005'],
      type: 'persistence',
    });
  }

  const suspiciousPrefetch = prefetchFindings.filter((f) =>
    f.extractedField === 'Referenced File' &&
    (f.value.toLowerCase().includes('.dll') || f.value.toLowerCase().includes('.exe'))
  );

  if (suspiciousPrefetch.length > 5) {
    results.push({
      id: safeRandomId(),
      title: 'Complex Binary with Multiple Dependencies',
      description: `Prefetch analysis reveals ${suspiciousPrefetch.length} referenced executables/DLLs, suggesting a complex or suspicious binary.`,
      findings: suspiciousPrefetch.slice(0, 5).map((f) => f.id),
      confidence: 0.70,
      severity: 'medium',
      mitreTags: ['T1027', 'T1055'],
      type: 'defense-evasion',
    });
  }

  return results.sort((a, b) => b.confidence - a.confidence);
}

export function suggestMITRE(finding: ForensicFinding): string[] {
  const suggestions: string[] = [];
  const lowerValue = finding.value.toLowerCase();
  const lowerSig = finding.forensicSignificance.toLowerCase();

  if (lowerSig.includes('persistence') || lowerSig.includes('auto-run')) {
    suggestions.push('T1543');
    if (lowerSig.includes('service')) suggestions.push('T1543.003');
    if (lowerSig.includes('task')) suggestions.push('T1053');
  }

  if (lowerSig.includes('process creation') || lowerSig.includes('execution')) {
    suggestions.push('T1059');
    if (lowerValue.includes('powershell')) suggestions.push('T1059.001');
    if (lowerValue.includes('cmd')) suggestions.push('T1059.003');
  }

  if (lowerSig.includes('logon') || lowerSig.includes('credential')) {
    suggestions.push('T1078');
    if (lowerSig.includes('failed')) suggestions.push('T1136');
  }

  if (lowerSig.includes('registry')) {
    suggestions.push('T1112');
  }

  if (finding.artifactType === 'prefetch') {
    suggestions.push('T1082');
  }

  if (lowerSig.includes('network') || lowerSig.includes('lateral')) {
    suggestions.push('T1021');
  }

  if (lowerSig.includes('defense') || lowerSig.includes('evasion')) {
    suggestions.push('T1027');
    suggestions.push('T1562');
  }

  return [...new Set(suggestions)].slice(0, 3);
}
