// frontend/src/App.jsx
import { useContext, useEffect, useState } from 'react';
import { AuthContext } from './context/AuthContext.jsx';
import Login from './components/Login.jsx';
import Register from './components/Register.jsx';
import Dashboard from './components/Dashboard.jsx';
import LegalDocs from './components/LegalDocs.jsx';

function getLegalDocFromPath(pathname) {
  const p = pathname.toLowerCase();
  if (p === '/terms' || p === '/tos') return 'tos';
  if (p === '/privacy') return 'privacy';
  return null;
}

export default function App() {
  const { user, showRegister } = useContext(AuthContext);
  const [legalDoc, setLegalDoc] = useState(() => getLegalDocFromPath(window.location.pathname));
  const [theme, setTheme] = useState(() => {
    const saved = localStorage.getItem('sc_theme_civic');
    return saved === 'dark' ? 'dark' : 'light';
  });

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    localStorage.setItem('sc_theme_civic', theme);
  }, [theme]);

  useEffect(() => {
    const handlePopState = () => {
      setLegalDoc(getLegalDocFromPath(window.location.pathname));
    };
    window.addEventListener('popstate', handlePopState);
    return () => window.removeEventListener('popstate', handlePopState);
  }, []);

  const openLegalDoc = (doc) => {
    setLegalDoc(doc);
    const targetPath = doc === 'tos' ? '/terms' : doc === 'privacy' ? '/privacy' : '/';
    if (window.location.pathname !== targetPath) {
      window.history.pushState({}, '', targetPath);
    }
  };

  const closeLegalDoc = () => {
    setLegalDoc(null);
    if (getLegalDocFromPath(window.location.pathname)) {
      window.history.pushState({}, '', '/');
    }
  };

  const toggleTheme = () => setTheme((prev) => (prev === 'dark' ? 'light' : 'dark'));

  return (
    <div className="min-h-screen bg-paper text-ink flex flex-col">
      <div className="flex-1">
        {!user ? (
          showRegister ? (
            <Register onOpenLegal={openLegalDoc} theme={theme} onToggleTheme={toggleTheme} />
          ) : (
            <Login onOpenLegal={openLegalDoc} theme={theme} onToggleTheme={toggleTheme} />
          )
        ) : (
          <Dashboard onOpenLegal={openLegalDoc} theme={theme} onToggleTheme={toggleTheme} />
        )}
      </div>

      <LegalDocs
        docType={legalDoc}
        onClose={closeLegalDoc}
        onSwitchDoc={openLegalDoc}
      />
    </div>
  );
}
