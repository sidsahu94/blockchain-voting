// frontend/src/components/AIPamphletScanner.jsx
import { useState, useRef, useEffect } from 'react';
import { createWorker } from 'tesseract.js';
import api from '../api/client.js';
import { AlertIcon, CheckIcon, ScanIcon, UploadIcon } from './Icons.jsx';

export default function AIPamphletScanner({ onDataExtracted }) {
  const [isScanning, setIsScanning] = useState(false);
  const [previewUrl, setPreviewUrl] = useState(null);
  const [scanSuccess, setScanSuccess] = useState(false);
  const [error, setError] = useState('');
  const [progress, setProgress] = useState(0);
  const [worker, setWorker] = useState(null);
  const fileRef = useRef(null);

  useEffect(() => {
    let activeWorker;
    let isMounted = true;

    const initWorker = async () => {
      try {
        activeWorker = await createWorker('eng', 1, {
          logger: (m) => {
            if (m.status === 'recognizing text') {
              setProgress(Math.round(m.progress * 100));
            }
          }
        });
        if (isMounted) setWorker(activeWorker);
      } catch (err) {
        console.warn('Browser Tesseract initialization warning:', err.message);
      }
    };
    initWorker();

    return () => {
      isMounted = false;
      if (activeWorker) activeWorker.terminate();
    };
  }, []);

  const handleFileUpload = (e) => {
    const file = e.target.files[0];
    if (file) {
      if (file.size > 10 * 1024 * 1024) return setError('Image must be under 10MB.');
      setError('');
      const url = URL.createObjectURL(file);
      setPreviewUrl(url);

      const reader = new FileReader();
      reader.onloadend = () => executeAIExtraction(reader.result);
      reader.readAsDataURL(file);
    }
  };

  const executeAIExtraction = async (base64Image) => {
    setIsScanning(true);
    setScanSuccess(false);
    setError('');
    setProgress(0);

    if (worker) {
      try {
        const { data: { text } } = await worker.recognize(base64Image);
        processExtractedText(text);
        return;
      } catch (err) {
        console.warn('Local OCR failed, falling back to server-side OCR engine:', err.message);
      }
    }

    try {
      const res = await api.post('/admin/scan-pamphlet', { imageBase64: base64Image });
      if (res.data) {
        setScanSuccess(true);
        onDataExtracted({ ...res.data, photo: previewUrl });
        setTimeout(() => setScanSuccess(false), 4000);
      }
    } catch (err) {
      console.error('OCR Extraction Failed:', err);
      setError('OCR extraction failed. Ensure the flyer image contains legible text.');
      setPreviewUrl(null);
    } finally {
      setIsScanning(false);
      setProgress(0);
    }
  };

  const processExtractedText = (text) => {
    const lines = text.split('\n').filter((l) => l.trim().length > 2);

    const candidateName = lines[0] || 'Candidate';
    const possibleEducation =
      lines.find(
        (l) =>
          l.toLowerCase().includes('university') ||
          l.toLowerCase().includes('degree') ||
          l.toLowerCase().includes('b.tech') ||
          l.toLowerCase().includes('ph.d')
      ) || 'Not Disclosed';
    const possiblePosition =
      lines.find(
        (l) =>
          l.toLowerCase().includes('vote') ||
          l.toLowerCase().includes('elect') ||
          l.toLowerCase().includes('director') ||
          l.toLowerCase().includes('leader')
      ) || 'Candidate';

    const agendaPoints = lines
      .filter((l) => l.startsWith('-') || l.startsWith('*'))
      .map((l) => l.replace(/[-*]/g, '').trim());

    const extractedDossier = {
      name: candidateName,
      age: 'Not Disclosed',
      education: possibleEducation,
      position: possiblePosition,
      experience: 'Extracted via Local OCR',
      agenda: agendaPoints.length > 0 ? agendaPoints : ['Platform commitments documented.'],
      legal_cases: [],
      work_done: lines.slice(1, 3).join(' ') || 'Civic initiatives documented on flyer.',
      photo: previewUrl
    };

    setScanSuccess(true);
    onDataExtracted(extractedDossier);
    setIsScanning(false);
    setProgress(0);
    setTimeout(() => setScanSuccess(false), 4000);
  };

  return (
    <div className="bg-inset p-5 rounded-sm border border-ink/15 space-y-4">
      <div className="flex items-center justify-between gap-2">
        <h3 className="text-sm font-semibold text-ink flex items-center gap-2">
          <ScanIcon className="w-4 h-4 text-pine" />
          Local Pamphlet OCR Scanner
        </h3>
        {scanSuccess && (
          <span className="flex items-center gap-1 text-[11px] font-mono text-pine-ink bg-pine-soft px-2 py-0.5 rounded-xs border border-pine/25">
            <CheckIcon className="w-3.5 h-3.5" /> Dossier Extracted
          </span>
        )}
      </div>

      {error && (
        <div className="p-3 bg-crimson-soft border border-crimson/30 text-crimson-ink text-xs rounded-sm flex items-center gap-2" role="alert">
          <AlertIcon className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {!previewUrl ? (
        <button
          type="button"
          onClick={() => fileRef.current?.click()}
          className="w-full border border-dashed border-ink/30 hover:border-pine bg-paper rounded-sm p-6 text-center transition-colors duration-150"
        >
          <UploadIcon className="w-6 h-6 text-pine mx-auto mb-2" />
          <p className="text-xs font-semibold text-ink">Select Campaign Flyer or Document</p>
          <p className="text-[11px] text-ink-muted mt-1">Accepts PNG, JPG, WebP up to 10MB</p>
          <input type="file" ref={fileRef} className="hidden" accept="image/*" onChange={handleFileUpload} />
        </button>
      ) : (
        <div className="relative rounded-sm overflow-hidden border border-ink/20">
          <img
            src={previewUrl}
            alt="Pamphlet preview"
            className={`w-full h-44 object-cover ${isScanning ? 'opacity-30' : ''}`}
          />

          {isScanning && (
            <div className="absolute inset-0 flex flex-col items-center justify-center bg-paper/90 p-4">
              <p className="text-xs font-mono text-ink font-semibold mb-2 tabular-figures">
                EXTRACTING TEXT ({progress}%)
              </p>
              <div className="w-3/4 bg-stone rounded-xs h-1.5 overflow-hidden border border-ink/15">
                <div className="bg-pine h-full transition-[width] duration-200" style={{ width: `${progress}%` }} />
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
