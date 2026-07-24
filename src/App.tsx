import { Layout } from './components/Layout';
import { useForensicStore } from './store';
import { WarRoom } from './pages/WarRoom';
import { Ingestion } from './pages/Ingestion';
import { Timeline } from './pages/Timeline';
import { FindingsMatrix } from './pages/FindingsMatrix';
import { EntityCorrelation } from './pages/EntityCorrelation';
import { EvidenceExport } from './pages/EvidenceExport';

const PAGE_COMPONENTS: Record<string, React.FC> = {
  'war-room': WarRoom,
  'ingestion': Ingestion,
  'timeline': Timeline,
  'findings': FindingsMatrix,
  'correlation': EntityCorrelation,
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
