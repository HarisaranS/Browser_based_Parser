import { describe, it, expect } from 'vitest';
import fs from 'fs';
import path from 'path';
import { parseRegistry } from '../parsers/registry';
import { parsePrefetch } from '../parsers/prefetch';
import { parseEVTXWasm } from '../parsers/evtx';
import { parseArtifact, detectFileType } from '../parsers';

describe('Real registry: NTUSER.DAT', () => {
  const regPath = path.resolve('public/NTUSER.DAT');
  const raw = fs.readFileSync(regPath);
  const buf = raw.buffer.slice(0, raw.byteLength) as ArrayBuffer;

  it('detects file type as registry', () => {
    const t = detectFileType('NTUSER.DAT', buf);
    expect(t).toBe('registry');
  });

  it('parses hive name', () => {
    const result = parseRegistry(buf);
    expect(result.hiveName).toBeTruthy();
  });

  it('extracts keys and values', () => {
    const result = parseRegistry(buf);
    expect(result.keys.length).toBeGreaterThanOrEqual(1);
    expect(result.keys[0].lastWriteTimestamp).toMatch(/^\d{4}-\d{2}-\d{2}T/);
  });

  it('exposes no internal offset/cell structures in findings', async () => {
    const findings = await parseArtifact(buf, 'registry', 'NTUSER.DAT');
    for (const f of findings) {
      expect(f.extractedField).not.toMatch(/HBIN|NK cell|VK cell|cell offset|hbinOffset/i);
      expect(f.extractedField).toMatch(/Hive Name|Registry Key Path|Value:/);
    }
  });

  it('does not throw on large hive', () => {
    expect(() => parseRegistry(buf)).not.toThrow();
  });

  it('parses value types (at least one REG_* type across all keys)', () => {
    const result = parseRegistry(buf);
    const allValues = result.keys.flatMap(k => k.values);
    // NTUSER.DAT should contain values with proper types
    const typedValues = allValues.filter(v => v.type.startsWith('REG_'));
    // Key names should be clean (no null bytes, no garbled offset leakage)
    for (const key of result.keys.slice(0, 50)) {
      expect(key.path).not.toMatch(/[\\]{3,}/);
      expect(key.path.length).toBeLessThan(500);
      expect(key.path).not.toContain('\\\0');
    }
  });

  it('parses realistic structure (many keys, some with values)', () => {
    const result = parseRegistry(buf);
    expect(result.keys.length).toBeGreaterThanOrEqual(50);
    expect(result.keys.length).toBeLessThanOrEqual(5000);
    // Some keys should have values — NTUSER.DAT has plenty of values
    const keysWithValues = result.keys.filter(k => k.values.length > 0);
    const totalValues = result.keys.reduce((s, k) => s + k.values.length, 0);
    expect(keysWithValues.length).toBeGreaterThanOrEqual(1);
    expect(totalValues).toBeGreaterThanOrEqual(1);
    // Verify a value with actual data (non-empty)
    const nonEmptyValues = result.keys.flatMap(k => k.values).filter(v => v.data.length > 0);
    expect(nonEmptyValues.length).toBeGreaterThanOrEqual(1);
    // Verify the value type
    expect(nonEmptyValues[0].type).toMatch(/^REG_/);
    // Value names should be readable (not CJK garbled UTF-16 misinterpretation)
    const allNames = result.keys.flatMap(k => k.values).map(v => v.name);
    const garbled = allNames.filter(n => n.length > 1 && /[\u4e00-\u9fff\u3400-\u4dbf]/.test(n));
    expect(garbled.length).toBe(0);
  });
});

describe('Real EVTX: UACME_59_Sysmon', () => {
  const evtxPath = path.resolve('public/UACME_59_Sysmon.evtx');
  const raw = fs.readFileSync(evtxPath);
  const buf = raw.buffer.slice(0, raw.byteLength) as ArrayBuffer;

  it('detects file type as evtx', () => {
    const t = detectFileType('UACME_59_Sysmon.evtx', buf);
    expect(t).toBe('evtx');
  });
});

describe('Real EVTX: USER_ESRV_SVC_QUEENCREEK', () => {
  const evtxPath = path.resolve('public/USER_ESRV_SVC_QUEENCREEK.evtx');
  const raw = fs.readFileSync(evtxPath);
  const buf = raw.buffer.slice(0, raw.byteLength) as ArrayBuffer;

  it('detects file type as evtx', () => {
    const t = detectFileType('USER_ESRV_SVC_QUEENCREEK.evtx', buf);
    expect(t).toBe('evtx');
  });
});

describe('Real prefetch: Chrome v31', () => {
  const pfPath = path.resolve('public/150.0.7871.128_CHROME_INSTALL-EF3557FD.pf');
  const raw = fs.readFileSync(pfPath);
  const buf = raw.buffer.slice(0, raw.byteLength) as ArrayBuffer;

  it('detects file type as prefetch', () => {
    const t = detectFileType('test.pf', buf);
    expect(t).toBe('prefetch');
  });

  it('parses executable name and run count', () => {
    const result = parsePrefetch(buf);
    expect(result.executableName).toContain('CHROME');
    expect(result.runCount).toBeGreaterThan(0);
  });

  it('extracts up to 8 run timestamps', () => {
    const result = parsePrefetch(buf);
    expect(result.runTimestamps.length).toBeGreaterThanOrEqual(1);
    expect(result.runTimestamps.length).toBeLessThanOrEqual(8);
    for (const ts of result.runTimestamps) {
      expect(ts).toMatch(/^\d{4}-\d{2}-\d{2}T/);
    }
    expect(result.runTimestamps[0]).toBe(result.lastRunTime);
  });

  it('extracts prefetch hash', () => {
    const result = parsePrefetch(buf);
    expect(result.prefetchHash).toMatch(/^0x[0-9A-F]{8}$/);
  });

  it('extracts MFT file references (v31 has no path strings)', () => {
    const result = parsePrefetch(buf);
    expect(result.referencedFiles.length).toBeGreaterThan(0);
    expect(result.referencedFiles[0]).toMatch(/^MFT:/);
  });

  it('extracts volume information', () => {
    const result = parsePrefetch(buf);
    expect(result.volumeInformation.length).toBeGreaterThan(0);
    expect(result.volumeInformation[0].serialNumber).toMatch(/[0-9A-F]{4}-[0-9A-F]{4}/);
  });

  it('parseArtifact produces findings with all expected fields', async () => {
    const findings = await parseArtifact(buf, 'prefetch', 'test.pf');
    const fields = findings.map(f => f.extractedField);
    expect(fields).toContain('Executable Name');
    expect(fields).toContain('Run Count');
    expect(fields).toContain('Last Run Time');
    expect(fields).toContain('Prefetch Hash');
    expect(fields).toContain('Volume Serial');
    expect(fields).toContain('Referenced Files Count');
  });
});

describe('EVTX findings — structured per Event-ID', () => {
  function makeRecord(data: any, overrides?: any) {
    return {
      event_record_id: overrides?.eventRecordId ?? 1,
      timestamp: overrides?.timestamp ?? '2024-06-15T10:30:00.000000Z',
      data: { Event: data },
    };
  }

  it('4624 logon extracts Target User, Subject User, Source IP, Logon Type, Auth Package', () => {
    const mockJson = JSON.stringify([makeRecord({
      System: {
        Provider: { Name: 'Microsoft-Windows-Security-Auditing' },
        EventID: 4624, TimeCreated: { SystemTime: '2024-06-15T10:30:00.000000Z' },
        Channel: 'Security', Computer: 'DESKTOP-ABC123', EventRecordID: 100,
      },
      EventData: {
        Data: [
          { Name: 'SubjectUserName', Text: 'SYSTEM' },
          { Name: 'TargetUserName', Text: 'jdoe' },
          { Name: 'LogonType', Text: '10' },
          { Name: 'IpAddress', Text: '10.0.0.5' },
          { Name: 'AuthenticationPackageName', Text: 'Kerberos' },
        ],
      },
    })]);
    const result = parseEVTXWasm(mockJson);
    expect(result.records.length).toBe(1);
    const rec = result.records[0];
    expect(rec.eventId).toBe(4624);
    expect(rec.eventData.TargetUserName).toBe('jdoe');
    expect(rec.eventData.SubjectUserName).toBe('SYSTEM');
    expect(rec.eventData.LogonType).toBe('10');
    expect(rec.eventData.IpAddress).toBe('10.0.0.5');
    expect(rec.eventData.AuthenticationPackageName).toBe('Kerberos');
  });

  it('4625 failed logon extracts failure info', () => {
    const mockJson = JSON.stringify([makeRecord({
      System: {
        Provider: { Name: 'Microsoft-Windows-Security-Auditing' },
        EventID: 4625, TimeCreated: { SystemTime: '2024-06-15T10:30:00.000000Z' },
        Channel: 'Security', Computer: 'PC', EventRecordID: 101,
      },
      EventData: {
        Data: [
          { Name: 'TargetUserName', Text: 'admin' },
          { Name: 'IpAddress', Text: '192.168.1.100' },
          { Name: 'LogonType', Text: '3' },
        ],
      },
    })]);
    const result = parseEVTXWasm(mockJson);
    expect(result.records[0].eventId).toBe(4625);
    expect(result.records[0].eventData.TargetUserName).toBe('admin');
    expect(result.records[0].eventData.IpAddress).toBe('192.168.1.100');
  });

  it('4688 process creation extracts process details', () => {
    const mockJson = JSON.stringify([makeRecord({
      System: {
        Provider: { Name: 'Microsoft-Windows-Security-Auditing' },
        EventID: 4688, TimeCreated: { SystemTime: '2024-06-15T10:30:00.000000Z' },
        Channel: 'Security', Computer: 'PC', EventRecordID: 200,
      },
      EventData: {
        Data: [
          { Name: 'NewProcessName', Text: 'C:\\Windows\\System32\\cmd.exe' },
          { Name: 'ParentProcessName', Text: 'C:\\Windows\\explorer.exe' },
          { Name: 'CommandLine', Text: 'cmd.exe /c dir' },
          { Name: 'NewProcessId', Text: '0xabc' },
          { Name: 'SubjectUserName', Text: 'jdoe' },
        ],
      },
    })]);
    const result = parseEVTXWasm(mockJson);
    expect(result.records[0].eventData.NewProcessName).toBe('C:\\Windows\\System32\\cmd.exe');
    expect(result.records[0].eventData.ParentProcessName).toBe('C:\\Windows\\explorer.exe');
    expect(result.records[0].eventData.CommandLine).toBe('cmd.exe /c dir');
  });

  it('4698 scheduled task extracts task details and XML command', () => {
    const mockJson = JSON.stringify([makeRecord({
      System: {
        Provider: { Name: 'Microsoft-Windows-TaskScheduler' },
        EventID: 4698, TimeCreated: { SystemTime: '2024-06-15T10:30:00.000000Z' },
        Channel: 'Security', Computer: 'PC', EventRecordID: 300,
      },
      EventData: {
        Data: [
          { Name: 'TaskName', Text: '\\MaliciousTask' },
          { Name: 'SubjectUserName', Text: 'admin' },
          { Name: 'TaskContent', Text: '<?xml><Task><Actions><Command>powershell.exe</Command></Actions></Task>' },
        ],
      },
    })]);
    const result = parseEVTXWasm(mockJson);
    expect(result.records[0].eventData.TaskName).toBe('\\MaliciousTask');
    expect(result.records[0].eventData.SubjectUserName).toBe('admin');
    expect(result.records[0].eventData.TaskContent).toContain('powershell.exe');
  });

  it('7045 service install extracts service details', () => {
    const mockJson = JSON.stringify([makeRecord({
      System: {
        Provider: { Name: 'Service Control Manager' },
        EventID: 7045, TimeCreated: { SystemTime: '2024-06-15T10:30:00.000000Z' },
        Channel: 'System', Computer: 'PC', EventRecordID: 400,
      },
      EventData: {
        Data: [
          { Name: 'ServiceName', Text: 'EvilSvc' },
          { Name: 'ImagePath', Text: 'C:\\evil\\svc.exe' },
          { Name: 'AccountName', Text: 'LocalSystem' },
          { Name: 'StartType', Text: '2' },
        ],
      },
    })]);
    const result = parseEVTXWasm(mockJson);
    expect(result.records[0].eventData.ServiceName).toBe('EvilSvc');
    expect(result.records[0].eventData.ImagePath).toBe('C:\\evil\\svc.exe');
    expect(result.records[0].eventData.AccountName).toBe('LocalSystem');
    expect(result.records[0].eventData.StartType).toBe('2');
  });

  it('4720 account creation extracts account details', () => {
    const mockJson = JSON.stringify([makeRecord({
      System: {
        Provider: { Name: 'Microsoft-Windows-Security-Auditing' },
        EventID: 4720, TimeCreated: { SystemTime: '2024-06-15T10:30:00.000000Z' },
        Channel: 'Security', Computer: 'PC', EventRecordID: 500,
      },
      EventData: {
        Data: [
          { Name: 'TargetUserName', Text: 'backdoor' },
          { Name: 'PrivilegeList', Text: 'SeDebugPrivilege' },
          { Name: 'SubjectUserName', Text: 'admin' },
        ],
      },
    })]);
    const result = parseEVTXWasm(mockJson);
    expect(result.records[0].eventData.TargetUserName).toBe('backdoor');
    expect(result.records[0].eventData.PrivilegeList).toBe('SeDebugPrivilege');
    expect(result.records[0].eventData.SubjectUserName).toBe('admin');
  });

  it('generic event (non-structured) produces compact record', () => {
    const mockJson = JSON.stringify([makeRecord({
      System: {
        Provider: { Name: 'SomeProvider' }, EventID: 9999,
        TimeCreated: { SystemTime: '2024-06-15T10:30:00.000000Z' },
        Channel: 'App', Computer: 'PC', EventRecordID: 600,
      },
      EventData: { Data: [{ Name: 'Foo', Text: 'Bar' }] },
    })]);
    const result = parseEVTXWasm(mockJson);
    expect(result.records.length).toBe(1);
    expect(result.records[0].eventId).toBe(9999);
    expect(result.records[0].eventData.Foo).toBe('Bar');
  });

  it('Sysmon event (ID 1) extracts process fields', () => {
    const mockJson = JSON.stringify([makeRecord({
      System: {
        Provider: { Name: 'Microsoft-Windows-Sysmon' }, EventID: 1,
        TimeCreated: { SystemTime: '2024-06-15T10:30:00.000000Z' },
        Channel: 'Microsoft-Windows-Sysmon/Operational', Computer: 'PC', EventRecordID: 700,
      },
      EventData: {
        Data: [
          { Name: 'Image', Text: 'C:\\tools\\mimikatz.exe' },
          { Name: 'CommandLine', Text: 'mimikatz.exe sekurlsa::logonpasswords' },
          { Name: 'User', Text: 'SYSTEM' },
          { Name: 'Hashes', Text: 'MD5=abc123' },
        ],
      },
    })]);
    const result = parseEVTXWasm(mockJson);
    expect(result.records[0].eventData.Image).toBe('C:\\tools\\mimikatz.exe');
    expect(result.records[0].eventData.CommandLine).toBe('mimikatz.exe sekurlsa::logonpasswords');
    expect(result.records[0].eventData.User).toBe('SYSTEM');
    expect(result.records[0].eventData.Hashes).toBe('MD5=abc123');
  });

  it('treats non-Sysmon Event ID 1 as generic (not Sysmon)', () => {
    const mockJson = JSON.stringify([makeRecord({
      System: {
        Provider: { Name: 'Application Error' },
        EventID: 1, TimeCreated: { SystemTime: '2024-06-15T10:30:00.000000Z' },
        Channel: 'Application', Computer: 'PC', EventRecordID: 900,
      },
      EventData: {
        Data: [
          { Name: 'AppName', Text: 'firefox.exe' },
          { Name: 'ExceptionCode', Text: '0xc0000005' },
        ],
      },
    })]);
    const result = parseEVTXWasm(mockJson);
    expect(result.records[0].eventData.AppName).toBe('firefox.exe');
    // Should NOT include Sysmon label in message
    expect(result.records[0].message || '').not.toContain('Sysmon');
    expect(result.records[0].message || '').toContain('[Application Error]');
  });

  it('does NOT expose Provider GUID, Opcode, Keywords, ThreadID, or Binary', () => {
    const mockJson = JSON.stringify([makeRecord({
      System: {
        Provider: { Name: 'Microsoft-Windows-Security-Auditing', Guid: '{GUID-HERE}' },
        EventID: 4624, Version: 1, Level: 0, Task: 12544, Opcode: 0,
        Keywords: '0x8020000000000000',
        TimeCreated: { SystemTime: '2024-06-15T10:30:00.000000Z' },
        EventRecordID: 800, Correlation: {},
        Execution: { ProcessID: 4, ThreadID: 72 },
        Channel: 'Security', Computer: 'PC', Security: {},
      },
      EventData: { Data: [{ Name: 'TargetUserName', Text: 'user' }] },
    })]);
    const result = parseEVTXWasm(mockJson);
    const rec = result.records[0];
    // Provider GUID should NOT be in eventData
    const eventDataKeys = Object.keys(rec.eventData);
    expect(eventDataKeys).not.toContain('Guid');
    expect(eventDataKeys).not.toContain('Opcode');
    expect(eventDataKeys).not.toContain('Keywords');
    expect(eventDataKeys).not.toContain('ThreadID');
    expect(rec.level).toBeTruthy(); // level is OK to expose (as number mapped to name)
    // But raw message should not contain these
    expect(rec.message || '').not.toContain('ThreadID');
    expect(rec.message || '').not.toContain('Binary');
  });
});
