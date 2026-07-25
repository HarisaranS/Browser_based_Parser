import type { EVTXData, EVTXRecord } from '../types';

function getNested(obj: any, path: string): any {
  return path.split('.').reduce((acc, key) => (acc && typeof acc === 'object' ? acc[key] : undefined), obj);
}

function extractString(obj: any, ...paths: string[]): string {
  for (const p of paths) {
    const v = getNested(obj, p);
    if (v !== undefined && v !== null) return String(v);
  }
  return '';
}

function extractNumber(obj: any, ...paths: string[]): number {
  for (const p of paths) {
    const v = getNested(obj, p);
    if (v !== undefined && v !== null) return typeof v === 'number' ? v : parseInt(String(v), 10) || 0;
  }
  return 0;
}

const LEVEL_NAMES: Record<number, string> = {
  0: 'Information',
  1: 'Critical',
  2: 'Error',
  3: 'Warning',
  4: 'Information',
  5: 'Verbose',
};

function levelName(raw: string | number): string {
  if (typeof raw === 'number') return LEVEL_NAMES[raw] ?? 'Information';
  const n = parseInt(raw, 10);
  if (!isNaN(n)) return LEVEL_NAMES[n] ?? 'Information';
  return raw || 'Information';
}

export function parseEVTXWasm(jsonStr: string): EVTXData {
  let rawRecords: unknown[];
  try {
    const parsed = JSON.parse(jsonStr);
    if (!Array.isArray(parsed)) return { records: [] };
    rawRecords = parsed;
  } catch {
    return { records: [] };
  }
  const records: EVTXRecord[] = [];

  for (const raw of rawRecords) {
    if (!raw || typeof raw !== 'object') continue;
    if ((raw as any).error) continue;

    const r = raw as any;
    const evt = r.data?.Event;
    const sys = evt?.System;

    const eventRecordId = typeof r.event_record_id === 'number' ? r.event_record_id : parseInt(r.event_record_id ?? '0', 10) || 0;

    let timestamp = r.timestamp || '';
    if (!timestamp) timestamp = extractString(sys, 'TimeCreated.SystemTime', 'TimeCreated.#text');
    if (!timestamp || timestamp === 'N/A') timestamp = 'N/A';

    const provider = extractString(sys, 'Provider.Name', 'Provider.#text', 'Provider.#attributes.Name', 'Provider');
    const rawEventId = extractNumber(sys, 'EventID.#text', 'EventID');
    const channel = extractString(sys, 'Channel');
    const computer = extractString(sys, 'Computer');
    const rawLevel = extractString(sys, 'Level.#text', 'Level');

    const rawData: Record<string, string> = {};
    const eventDataObj = evt?.EventData;
    if (eventDataObj?.Data && Array.isArray(eventDataObj.Data)) {
      for (const item of eventDataObj.Data) {
        const name = item.Name || '';
        const text = item.Text ?? item['#text'] ?? '';
        if (name) rawData[name] = String(text);
      }
    } else if (eventDataObj && typeof eventDataObj === 'object') {
      for (const [k, v] of Object.entries(eventDataObj)) {
        if (k === 'Data' || k === '#attributes') continue;
        if (v !== null && v !== undefined) {
          rawData[k] = String(typeof v === 'object' ? (v as any)['#text'] ?? v : v);
        }
      }
    }

    const eventDataKeys = Object.keys(rawData);
    const providerName = provider || 'Unknown';
    const isSysmon = providerName.toLowerCase().includes('sysmon');
    let message = '';
    if (rawEventId === 4624 || rawEventId === 4625) {
      const target = rawData['TargetUserName'] || '';
      const ip = rawData['IpAddress'] || '';
      message = `${rawEventId === 4624 ? 'Successful' : 'Failed'} logon${target ? ` for ${target}` : ''}${ip ? ` from ${ip}` : ''}`;
    } else if (rawEventId === 4688) {
      message = `Process created: ${rawData['NewProcessName'] || rawData['ProcessName'] || 'Unknown'}`;
    } else if (rawEventId === 4698) {
      message = `Scheduled task created: ${rawData['TaskName'] || 'Unknown'}`;
    } else if (rawEventId === 7045) {
      message = `Service installed: ${rawData['ServiceName'] || 'Unknown'}`;
    } else if (rawEventId === 4720) {
      message = `Account created: ${rawData['TargetUserName'] || 'Unknown'}`;
    } else if (rawEventId >= 1 && rawEventId <= 30 && isSysmon) {
      message = `Sysmon event ${rawEventId}: ${rawData['Image'] || rawData['TargetFilename'] || ''}`;
    } else {
      const firstVal = eventDataKeys.length > 0 ? `${eventDataKeys[0]}=${rawData[eventDataKeys[0]]}` : '';
      message = `Event ${rawEventId}${providerName !== 'Unknown' ? ` [${providerName}]` : ''}: ${firstVal}`;
    }

    records.push({
      eventId: rawEventId || 0,
      timestamp,
      providerName: provider || 'Unknown',
      channel: channel || 'N/A',
      computer: computer || 'N/A',
      eventRecordId,
      level: levelName(rawLevel),
      eventData: rawData,
      message,
    });
  }

  return { records };
}
