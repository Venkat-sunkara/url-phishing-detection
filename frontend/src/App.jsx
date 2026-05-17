import { useState } from 'react';
import Background3D from './Background3D';
import './App.css';

function App() {
  const [url, setUrl] = useState('');
  const [loading, setLoading] = useState(false);
  const [results, setResults] = useState(null);
  const [error, setError] = useState(null);

  const handleAnalyze = async (e) => {
    e.preventDefault();
    if (!url) return;

    setLoading(true);
    setError(null);
    setResults(null);

    try {
      const response = await fetch('http://localhost:8000/api/analyze', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ url }),
      });

      if (!response.ok) {
        throw new Error('Failed to analyze URL');
      }

      const data = await response.json();
      setResults(data);
    } catch (err) {
      setError(err.message || 'An error occurred while connecting to the backend.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <>
      <Background3D />
      <div className="app-container" style={{ position: 'relative', zIndex: 1 }}>
        <h1>PhishGuard AI</h1>
        <p className="subtitle">Advanced URL Threat Detection & Machine Learning Analysis</p>

        <form className="search-container" onSubmit={handleAnalyze}>
          <input
            type="text"
            className="url-input"
            placeholder="Paste URL to scan (e.g., https://example.com)"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            disabled={loading}
          />
          <button type="submit" className="analyze-btn" disabled={loading || !url}>
            {loading ? <span className="loader"></span> : 'Analyze'}
          </button>
        </form>

        {error && <div className="error-message">⚠️ {error}</div>}

        {results && (
          <div className="results-grid">
            <div className="glass-panel score-card">
              <div className={`score-circle risk-${results.risk.level.split(' ')[0]}`}>
                {results.risk.score}
              </div>
              <div className={`level-text risk-${results.risk.level.split(' ')[0]}`}>
                {results.risk.level}
              </div>
              <p style={{ marginTop: '1rem', color: 'var(--text-muted)' }}>
                Threat Score (0-100)
              </p>
            </div>

            <div className="glass-panel details-card">
              <h3>Analysis Report</h3>
              
              {results.risk.reasons.length > 0 ? (
                <ul className="reasons-list">
                  {results.risk.reasons.map((reason, idx) => (
                    <li key={idx}>{reason}</li>
                  ))}
                </ul>
              ) : (
                <div className="safe-message" style={{marginBottom: '2rem'}}>
                  <span>✅</span> No obvious phishing indicators detected. The URL appears structurally sound and uses a valid SSL certificate.
                </div>
              )}

              {/* Machine Learning Output Section */}
              {results.ml_predictions && Object.keys(results.ml_predictions).length > 0 && (
                <>
                  <h3 style={{ marginTop: '2rem' }}>AI Model Predictions</h3>
                  <div className="features-grid">
                    <div className="feature-item">
                      <span className="feature-label">Random Forest</span>
                      <span className={`feature-value ${results.ml_predictions.random_forest === 'Phishing' ? 'text-danger' : 'text-safe'}`} 
                            style={{color: results.ml_predictions.random_forest === 'Phishing' ? 'var(--danger-red)' : 'var(--safe-green)'}}>
                        {results.ml_predictions.random_forest}
                      </span>
                    </div>
                    <div className="feature-item">
                      <span className="feature-label">Gradient Boosting</span>
                      <span className={`feature-value ${results.ml_predictions.gradient_boosting === 'Phishing' ? 'text-danger' : 'text-safe'}`}
                            style={{color: results.ml_predictions.gradient_boosting === 'Phishing' ? 'var(--danger-red)' : 'var(--safe-green)'}}>
                        {results.ml_predictions.gradient_boosting}
                      </span>
                    </div>
                    <div className="feature-item">
                      <span className="feature-label">Decision Tree</span>
                      <span className={`feature-value ${results.ml_predictions.decision_tree === 'Phishing' ? 'text-danger' : 'text-safe'}`}
                            style={{color: results.ml_predictions.decision_tree === 'Phishing' ? 'var(--danger-red)' : 'var(--safe-green)'}}>
                        {results.ml_predictions.decision_tree}
                      </span>
                    </div>
                  </div>
                </>
              )}

              <h3 style={{ marginTop: '2rem' }}>Extracted Features</h3>
              <div className="features-grid">
                <div className="feature-item">
                  <span className="feature-label">SSL Valid</span>
                  <span className="feature-value">{results.features.ssl_valid ? 'Yes' : 'No'}</span>
                </div>
                <div className="feature-item">
                  <span className="feature-label">Is Live</span>
                  <span className="feature-value">{results.features.is_live ? 'Yes' : 'No'}</span>
                </div>
                <div className="feature-item">
                  <span className="feature-label">Domain Age</span>
                  <span className="feature-value">{results.features.domain_age_days}d</span>
                </div>
                <div className="feature-item">
                  <span className="feature-label">URL Length</span>
                  <span className="feature-value">{results.features.url_length}</span>
                </div>
                <div className="feature-item">
                  <span className="feature-label">Special Chars</span>
                  <span className="feature-value">{results.features.count_special_chars}</span>
                </div>
                <div className="feature-item">
                  <span className="feature-label">IP in URL</span>
                  <span className="feature-value">{results.features.contains_ip ? 'Yes' : 'No'}</span>
                </div>
              </div>
            </div>
          </div>
        )}
      </div>
    </>
  );
}

export default App;
