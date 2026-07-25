import { Shield } from 'lucide-react';
import type { StegoReport } from './type-defs';

interface Props {
  report: StegoReport;
}

export default function StegoMitreAttackMap({ report }: Props) {
  const getTechniques = () => {
    const category = report.fileCategory;
    if (category === 'audio') {
      return [
        { id: 'T1027.003', name: 'Steganography: Audio Covert Payload', desc: 'Audio streams used to cover/encrypt hidden payload data.' },
        { id: 'T1041', name: 'Exfiltration Over C2 Channel', desc: 'Covert channel using audio encoding protocols.' },
      ];
    }
    if (category === 'video') {
      return [
        { id: 'T1027.003', name: 'Steganography: Video Frame Payload', desc: 'Hiding files within video container frames.' },
        { id: 'T1105', name: 'Ingress Tool Transfer', desc: 'Tools or payloads hidden inside video files to bypass detection.' },
      ];
    }
    if (category === 'pdf') {
      return [
        { id: 'T1204.002', name: 'User Execution: Malicious File', desc: 'Malicious PDF utilizing /JavaScript execution or Launch commands.' },
        { id: 'T1027', name: 'Obfuscated Files or Information', desc: 'Hiding executable code/actions inside raw PDF object streams.' },
      ];
    }
    if (category === 'docx') {
      return [
        { id: 'T1566.001', name: 'Phishing: Spearphishing Attachment', desc: 'spearphishing document containing macros.' },
        { id: 'T1204.002', name: 'User Execution: Malicious File', desc: 'Executing document macro instructions.' },
        { id: 'T1027', name: 'Obfuscated Files or Information', desc: 'Hidden or custom XML structures inside document containers.' },
      ];
    }
    if (category === 'zip') {
      return [
        { id: 'T1027.009', name: 'Obfuscated Files or Information: Archive', desc: 'Archive files bundling malicious tools.' },
        { id: 'T1027.010', name: 'Command and Scripting Interpreter', desc: 'Files inside zip directory targeting command prompts.' },
      ];
    }
    if (category === 'text') {
      return [
        { id: 'T1027', name: 'Obfuscated Files or Information', desc: 'Zero-width space spans or Homoglyphs lookalike letters used to hide malware strings.' },
      ];
    }
    if (category === 'email') {
      return [
        { id: 'T1566.001', name: 'Phishing: Spearphishing Attachment', desc: 'Malicious email messages delivering target payloads.' },
      ];
    }
    return [
      { id: 'T1027', name: 'Obfuscated Files or Information', desc: 'Steganography hides data in media structures.' },
      { id: 'T1041', name: 'Exfiltration Over C2 Channel', desc: 'Exfiltrated data may be embedded inside media objects.' },
    ];
  };

  const techniques = getTechniques();

  return (
    <div className="space-y-4">
      <div className="rounded-lg border border-gray-800 bg-gray-900 p-6">
        <h2 className="text-2xl font-bold mb-4">MITRE ATT&CK Mapping</h2>
        <div className="grid grid-cols-1 gap-4">
          {techniques.map((t) => (
            <div key={t.id} className="rounded-lg border border-gray-800 bg-gray-800/50 p-4">
              <div className="flex items-center gap-2 text-sm font-semibold text-white">
                <Shield className="h-4 w-4 text-blue-400" />
                {t.id} — {t.name}
              </div>
              <p className="mt-1 text-xs text-gray-400">{t.desc}</p>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
