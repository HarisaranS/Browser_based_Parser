import { create } from 'zustand';
import type { ForensicFinding, IngestedFile, CaseMetadata, Page, ArtifactType, Severity, ForensicNote } from '../types';

interface ForensicState {
  page: Page;
  setPage: (p: Page) => void;

  theme: 'dark' | 'light';
  setTheme: (t: 'dark' | 'light') => void;
  toggleTheme: () => void;

  files: IngestedFile[];
  addFile: (f: IngestedFile) => void;
  updateFile: (id: string, updates: Partial<IngestedFile>) => void;
  removeFile: (id: string) => void;

  records: ForensicFinding[];
  addRecords: (r: ForensicFinding[]) => void;
  updateRecord: (id: string, updates: Partial<ForensicFinding>) => void;

  caseMetadata: CaseMetadata;
  updateCaseMeta: (updates: Partial<CaseMetadata>) => void;

  highlightedEntity: string | null;
  setHighlightedEntity: (entity: string | null) => void;

  addNoteToRecord: (findingId: string, note: string) => void;
  addMitreTagToRecord: (findingId: string, code: string, name: string, confidence: number) => void;

  searchQuery: string;
  setSearchQuery: (q: string) => void;
  filterType: ArtifactType | 'all';
  setFilterType: (t: ArtifactType | 'all') => void;
  filterSeverity: Severity | 'all';
  setFilterSeverity: (s: Severity | 'all') => void;
  sortField: 'timestamp' | 'severity' | 'artifactType' | 'extractedField';
  sortDir: 'asc' | 'desc';
  setSortField: (f: 'timestamp' | 'severity' | 'artifactType' | 'extractedField') => void;
  toggleSortDir: () => void;

  expandedRecordId: string | null;
  setExpandedRecordId: (id: string | null) => void;

  notes: ForensicNote[];
  addNote: (n: ForensicNote) => void;
  deleteNote: (id: string) => void;

  totalBytesIngested: number;
  addBytesIngested: (bytes: number) => void;

  isParsing: boolean;
  setIsParsing: (v: boolean) => void;
  parsingProgress: string;
  setParsingProgress: (s: string) => void;
  clearAll: () => void;
}

const defaultCase: CaseMetadata = {
  caseId: 'PWN-2026-084',
  caseName: 'Operation Blackpearl',
  examinerName: '',
  description: '',
  createdAt: new Date().toISOString(),
  updatedAt: new Date().toISOString(),
};

export const useForensicStore = create<ForensicState>((set) => ({
  page: 'war-room',
  setPage: (p) => set({ page: p }),

  theme: 'dark',
  setTheme: (t) => {
    set({ theme: t });
    if (t === 'light') {
      document.documentElement.classList.add('light');
    } else {
      document.documentElement.classList.remove('light');
    }
  },
  toggleTheme: () => set((s) => {
    const nextTheme = s.theme === 'dark' ? 'light' : 'dark';
    if (nextTheme === 'light') {
      document.documentElement.classList.add('light');
    } else {
      document.documentElement.classList.remove('light');
    }
    return { theme: nextTheme };
  }),

  files: [],
  addFile: (f) => set((s) => ({ files: [...s.files, f] })),
  updateFile: (id, updates) => set((s) => ({
    files: s.files.map((f) => (f.id === id ? { ...f, ...updates } : f)),
  })),
  removeFile: (id) => set((s) => ({ files: s.files.filter((f) => f.id !== id) })),

  records: [],
  addRecords: (r) => set((s) => ({ records: [...s.records, ...r] })),
  updateRecord: (id, updates) => set((s) => ({
    records: s.records.map((r) => (r.id === id ? { ...r, ...updates } : r)),
  })),

  caseMetadata: defaultCase,
  updateCaseMeta: (updates) => set((s) => ({
    caseMetadata: { ...s.caseMetadata, ...updates, updatedAt: new Date().toISOString() },
  })),

  highlightedEntity: null,
  setHighlightedEntity: (entity) => set({ highlightedEntity: entity }),

  addNoteToRecord: (findingId, note) => set((s) => ({
    records: s.records.map((r) => {
      if (r.id !== findingId) return r;
      const notes = r.notes ?? [];
      if (notes.length >= 100) return r;
      return { ...r, notes: [...notes, note] };
    }),
  })),
  addMitreTagToRecord: (findingId, code, name, confidence) => set((s) => ({
    records: s.records.map((r) => {
      if (r.id !== findingId) return r;
      const mitreTags = r.mitreTags ?? [];
      if (mitreTags.some((t) => t.code === code)) return { ...r, mitreTags };
      return { ...r, mitreTags: [...mitreTags, { code, name, confidence }] };
    }),
  })),

  searchQuery: '',
  setSearchQuery: (q) => set({ searchQuery: q }),
  filterType: 'all',
  setFilterType: (t) => set({ filterType: t }),
  filterSeverity: 'all',
  setFilterSeverity: (s) => set({ filterSeverity: s }),
  sortField: 'timestamp',
  sortDir: 'desc',
  setSortField: (f) => set({ sortField: f }),
  toggleSortDir: () => set((s) => ({ sortDir: s.sortDir === 'asc' ? 'desc' : 'asc' })),

  expandedRecordId: null,
  setExpandedRecordId: (id) => set((s) => ({ expandedRecordId: s.expandedRecordId === id ? null : id })),

  notes: [],
  addNote: (n) => set((s) => ({ notes: s.notes.length < 200 ? [...s.notes, n] : s.notes })),
  deleteNote: (id) => set((s) => ({ notes: s.notes.filter((n) => n.id !== id) })),

  totalBytesIngested: 0,
  addBytesIngested: (bytes) => set((s) => ({ totalBytesIngested: s.totalBytesIngested + bytes })),

  isParsing: false,
  setIsParsing: (v) => set({ isParsing: v }),
  parsingProgress: '',
  setParsingProgress: (s) => set({ parsingProgress: s }),
  clearAll: () => set({
    files: [], records: [], notes: [], totalBytesIngested: 0,
    highlightedEntity: null, expandedRecordId: null,
    caseMetadata: { ...defaultCase, createdAt: new Date().toISOString(), updatedAt: new Date().toISOString() },
  }),
}));
