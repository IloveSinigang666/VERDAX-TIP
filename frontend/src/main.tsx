import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { createBrowserRouter, RouterProvider } from 'react-router-dom'
import './index.css'
import Layout from './components/layout/Layout'
import Overview from './pages/Overview'
import Search from './pages/Search'
import Indicators from './pages/Indicators'
import IndicatorDetail from './pages/IndicatorDetail'
import GeoActivity from './pages/GeoActivity'
import GraphPage from './pages/GraphPage'
import Actors from './pages/Actors'
import Malware from './pages/Malware'
import Campaigns from './pages/Campaigns'
import Vulnerabilities from './pages/Vulnerabilities'
import VulnerabilityDetail from './pages/VulnerabilityDetail'
import AttackMatrix from './pages/AttackMatrix'
import EntityDetail from './pages/EntityDetail'
import Feeds from './pages/Feeds'
import Investigations from './pages/Investigations'
import InvestigationDetail from './pages/InvestigationDetail'
import Reports from './pages/Reports'
import Integrations from './pages/Integrations'
import Settings from './pages/Settings'

const router = createBrowserRouter([
  {
    path: '/',
    element: <Layout />,
    children: [
      { index: true, element: <Overview /> },
      { path: 'search', element: <Search /> },
      { path: 'indicators', element: <Indicators /> },
      { path: 'indicators/:stixId', element: <IndicatorDetail /> },
      { path: 'geo', element: <GeoActivity /> },
      { path: 'graph', element: <GraphPage /> },
      { path: 'actors', element: <Actors /> },
      { path: 'malware', element: <Malware /> },
      { path: 'campaigns', element: <Campaigns /> },
      { path: 'vulnerabilities', element: <Vulnerabilities /> },
      { path: 'vulnerabilities/:cveId', element: <VulnerabilityDetail /> },
      { path: 'attack', element: <AttackMatrix /> },
      { path: 'attack/techniques/:stixId', element: <EntityDetail /> },
      { path: 'entities/:stixId', element: <EntityDetail /> },
      { path: 'feeds', element: <Feeds /> },
      { path: 'investigations', element: <Investigations /> },
      { path: 'investigations/:id', element: <InvestigationDetail /> },
      { path: 'reports', element: <Reports /> },
      { path: 'integrations', element: <Integrations /> },
      { path: 'settings', element: <Settings /> },
    ],
  },
])

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <RouterProvider router={router} />
  </StrictMode>,
)
