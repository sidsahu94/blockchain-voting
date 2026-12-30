// backend/src/controllers/ai.controller.js
import Tesseract from 'tesseract.js';

export const AIController = {
  async scanPamphlet(req, res, _next) {
    const { imageBase64 } = req.body;

    if (!imageBase64) {
      return res.status(400).json({ error: 'Image data is required for local extraction.' });
    }

    try {
      console.log('Initiating Local Tesseract OCR Scan...');
      
      // Strip the base64 prefix to get the raw image buffer
      const base64Data = imageBase64.replace(/^data:image\/(png|jpeg|jpg|webp);base64,/, '');
      if (base64Data.length > 9_500_000) {
        return res.status(413).json({ error: 'Image payload exceeds maximum OCR size.' });
      }
      const buffer = Buffer.from(base64Data, 'base64');
      if (buffer.length === 0) {
        return res.status(400).json({ error: 'Invalid base64 image payload.' });
      }

      // Run Tesseract.js completely locally (Zero Cost)
      const { data: { text } } = await Tesseract.recognize(buffer, 'eng');
      
      // Heuristic Data Extraction (Replaces Expensive LLM)
      const lines = text.split('\n').filter(l => l.trim().length > 2);
      
      const candidateName = lines[0] || "Unknown Candidate";
      const possibleEducation = lines.find(l => l.toLowerCase().includes('university') || l.toLowerCase().includes('degree') || l.toLowerCase().includes('b.sc')) || "Not Disclosed";
      const possiblePosition = lines.find(l => l.toLowerCase().includes('vote') || l.toLowerCase().includes('elect') || l.toLowerCase().includes('council') || l.toLowerCase().includes('director')) || "Candidate";
      
      const agendaPoints = lines.filter(l => l.startsWith('-') || l.startsWith('•')).map(l => l.replace(/[-•]/g, '').trim());

      const parsedData = {
        name: candidateName,
        age: "Not Disclosed",
        education: possibleEducation,
        position: possiblePosition,
        experience: "Extracted via Local Free OCR",
        agenda: agendaPoints.length > 0 ? agendaPoints : ["Data points not explicitly formatted."],
        legal_cases: [],
        work_done: lines.slice(1, 3).join(' ')
      };

      res.json(parsedData);

    } catch (err) {
      console.error('🚨 Local OCR Extraction Failed:', err);
      res.status(500).json({ error: 'Local processing failed. Ensure the image is clear and valid.' });
    }
  }
};