import { Layout } from './components/Layout';
import { useForensicStore } from './store';
import { Dashboard } from './pages/Dashboard';
import { WarRoom } from './pages/WarRoom';
import { Ingestion } from './pages/Ingestion';
import { Timeline } from './pages/Timeline';
import { FindingsMatrix } from './pages/FindingsMatrix';
import { EntityCorrelation } from './pages/EntityCorrelation';
import { EvidenceExport } from './pages/EvidenceExport';
import { AnalystWorkspace } from './pages/AnalystWorkspace';
import { Steganography } from './pages/Steganography';

const PAGE_COMPONENTS: Record<string, React.FC> = {
  'dashboard': Dashboard,
  'war-room': WarRoom,
  'ingestion': Ingestion,
  'timeline': Timeline,
  'findings': FindingsMatrix,
  'stego': Steganography,
  'correlation': EntityCorrelation,
  'workspace': AnalystWorkspace,
  'export': EvidenceExport,
};

function App() {
  const page = useForensicStore((s) => s.page);
  const PageComponent = PAGE_COMPONENTS[page] || WarRoom;

  return (
    <Layout>
      <PageComponent />
    </Layout>
  );
}

export default App;
