// frontend/src/components/CandidateModal.jsx
import { useState, useEffect } from 'react';
import api from '../api/client.js';
import {
  AlertIcon,
  BriefcaseIcon,
  CloseIcon,
  CommentIcon,
  DocumentIcon,
  UploadIcon
} from './Icons.jsx';
import { SkeletonCardList } from './Skeleton.jsx';

export default function CandidateModal({ candidate, onClose, onVote }) {
  const [reviews, setReviews] = useState([]);
  const [isLoadingReviews, setIsLoadingReviews] = useState(true);

  const [reviewText, setReviewText] = useState('');
  const [proofUrl, setProofUrl] = useState('');
  const [reviewError, setReviewError] = useState('');
  const [isSubmittingReview, setIsSubmittingReview] = useState(false);

  useEffect(() => {
    const handleKeyDown = (e) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [onClose]);

  const fetchReviews = async () => {
    try {
      setIsLoadingReviews(true);
      const res = await api.get(`/reviews/${encodeURIComponent(candidate.name)}`);
      setReviews(res.data);
    } catch (err) {
      console.error('Failed to fetch candidate reviews', err);
    } finally {
      setIsLoadingReviews(false);
    }
  };

  useEffect(() => {
    let isMounted = true;
    const loadReviews = async () => {
      if (candidate && candidate.name !== 'NOTA') {
        try {
          setIsLoadingReviews(true);
          const res = await api.get(`/reviews/${encodeURIComponent(candidate.name)}`);
          if (isMounted) setReviews(res.data);
        } catch (err) {
          console.error('Failed to fetch candidate reviews', err);
        } finally {
          if (isMounted) setIsLoadingReviews(false);
        }
      } else if (isMounted) {
        setIsLoadingReviews(false);
      }
    };
    loadReviews();
    return () => {
      isMounted = false;
    };
  }, [candidate]);

  const submitReview = async () => {
    if (!reviewText.trim()) return;
    setIsSubmittingReview(true);
    setReviewError('');
    try {
      await api.post('/reviews', {
        candidateName: candidate.name,
        reviewText: reviewText.trim(),
        proofUrl: proofUrl.trim()
      });
      setReviewText('');
      setProofUrl('');
      await fetchReviews();
    } catch (err) {
      setReviewError(err.response?.data?.error || 'Failed to submit civic audit.');
    } finally {
      setIsSubmittingReview(false);
    }
  };

  if (!candidate) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-ink/50"
      role="dialog"
      aria-modal="true"
      aria-labelledby="candidate-modal-name"
    >
      <div className="ledger-panel w-full max-w-4xl flex flex-col max-h-[90vh] overflow-hidden">
        <div className="px-6 py-5 border-b border-ink/15 bg-stone flex items-start justify-between gap-4 shrink-0">
          <div className="flex flex-col sm:flex-row gap-5 items-center sm:items-start">
            {candidate.photo || candidate.party_logo ? (
              <img
                src={candidate.photo || candidate.party_logo}
                alt={candidate.name}
                className="w-20 h-20 rounded-sm object-cover border border-ink/20 bg-inset"
              />
            ) : (
              <div className="w-20 h-20 rounded-sm bg-inset border border-ink/20 flex items-center justify-center">
                <span className="text-2xl font-mono font-semibold text-pine-ink">
                  {candidate.name.charAt(0)}
                </span>
              </div>
            )}
            <div className="text-center sm:text-left space-y-1.5">
              <h2 id="candidate-modal-name" className="text-2xl font-semibold text-ink">
                {candidate.name}
              </h2>
              <div className="flex flex-wrap gap-2 justify-center sm:justify-start">
                <span className="px-2.5 py-0.5 bg-pine-soft text-pine-ink border border-pine/25 rounded-xs text-xs font-mono">
                  {candidate.position || candidate.role || 'CANDIDATE'}
                </span>
                {candidate.age && (
                  <span className="px-2.5 py-0.5 bg-inset text-ink-secondary border border-ink/15 rounded-xs text-xs font-mono">
                    {candidate.age} Years
                  </span>
                )}
                {candidate.education && (
                  <span className="px-2.5 py-0.5 bg-inset text-ink-secondary border border-ink/15 rounded-xs text-xs">
                    {candidate.education}
                  </span>
                )}
              </div>
            </div>
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label="Close dossier"
            className="p-2 bg-inset hover:bg-paper border border-ink/20 rounded-sm text-ink transition-colors duration-150 shrink-0"
          >
            <CloseIcon className="w-4 h-4" />
          </button>
        </div>

        <div className="overflow-y-auto flex-1 p-6 md:p-8 bg-paper">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-8">
            <div className="space-y-6">
              <section className="space-y-2.5">
                <h3 className="text-xs font-mono font-semibold text-ink-muted uppercase flex items-center gap-2">
                  <BriefcaseIcon className="w-4 h-4 text-pine" />
                  Verified Background & Record
                </h3>
                <p className="text-sm text-ink bg-inset p-4 rounded-sm border border-ink/15 leading-relaxed">
                  {candidate.work_done || candidate.desc || 'No historical record submitted.'}
                </p>
              </section>

              <section className="space-y-2.5">
                <h3 className="text-xs font-mono font-semibold text-ink-muted uppercase flex items-center gap-2">
                  <DocumentIcon className="w-4 h-4 text-pine" />
                  Declared Agenda Items
                </h3>
                {candidate.agenda && Array.isArray(candidate.agenda) && candidate.agenda.length > 0 ? (
                  <ol className="divide-y divide-ink/10 border border-ink/15 bg-inset rounded-sm">
                    {candidate.agenda.map((item, i) => (
                      <li key={i} className="flex items-start gap-3 p-3.5 text-sm text-ink">
                        <span className="font-mono text-xs text-pine-ink font-semibold pt-0.5 tabular-figures">
                          {String(i + 1).padStart(2, '0')}
                        </span>
                        <span className="leading-relaxed">{item}</span>
                      </li>
                    ))}
                  </ol>
                ) : (
                  <div className="bg-inset p-4 rounded-sm border border-ink/15 text-ink-muted text-xs font-mono">
                    No agenda items documented.
                  </div>
                )}
              </section>
            </div>

            <div className="space-y-6">
              <section className="space-y-2.5">
                <h3 className="text-xs font-mono font-semibold text-ink-muted uppercase flex items-center gap-2">
                  <AlertIcon className="w-4 h-4 text-crimson" />
                  Legal & Compliance Record
                </h3>
                {!candidate.legal_cases || candidate.legal_cases.length === 0 ? (
                  <div className="bg-pine-soft border border-pine/30 p-4 rounded-sm text-pine-ink text-xs font-medium">
                    No disclosed legal proceedings on file.
                  </div>
                ) : (
                  <div className="space-y-2.5">
                    {candidate.legal_cases.map((c, i) => (
                      <div key={i} className="bg-crimson-soft border border-crimson/30 p-4 rounded-sm space-y-1.5">
                        <span className="inline-block px-2 py-0.5 bg-inset border border-crimson/30 rounded-xs text-[11px] font-mono text-crimson-ink">
                          STATUS: {c.status}
                        </span>
                        <p className="text-sm text-ink">{c.reason}</p>
                      </div>
                    ))}
                  </div>
                )}
              </section>

              <section className="space-y-3">
                <h3 className="text-xs font-mono font-semibold text-ink-muted uppercase flex items-center gap-2">
                  <CommentIcon className="w-4 h-4 text-pine" />
                  Public Civic Audits
                </h3>

                <div className="bg-inset p-4 rounded-sm border border-ink/15 space-y-3">
                  <label htmlFor="civic-review-input" className="sr-only">
                    Submit civic review
                  </label>
                  <textarea
                    id="civic-review-input"
                    value={reviewText}
                    onChange={(e) => {
                      setReviewText(e.target.value);
                      if (reviewError) setReviewError('');
                    }}
                    placeholder="Document verifiable civic evidence or audit notes..."
                    className="w-full bg-paper border border-ink/20 focus:border-pine rounded-sm p-3 text-xs text-ink resize-none h-20"
                  />
                  {reviewError && (
                    <div className="p-2.5 bg-crimson-soft border border-crimson/30 text-crimson-ink text-xs rounded-sm" role="alert">
                      {reviewError}
                    </div>
                  )}
                  <div className="flex flex-col sm:flex-row gap-2.5">
                    <div className="flex-1 relative">
                      <UploadIcon className="absolute left-3 top-1/2 -translate-y-1/2 w-3.5 h-3.5 text-ink-muted" />
                      <input
                        aria-label="Evidence URL"
                        value={proofUrl}
                        onChange={(e) => setProofUrl(e.target.value)}
                        type="url"
                        placeholder="Evidence URL (https://..., optional)"
                        className="w-full pl-8 pr-3 py-2 bg-paper border border-ink/20 focus:border-pine rounded-sm text-xs text-ink"
                      />
                    </div>
                    <button
                      type="button"
                      onClick={submitReview}
                      disabled={isSubmittingReview || !reviewText}
                      className="px-4 py-2 bg-pine hover:bg-pine-hover text-on-accent rounded-sm text-xs font-medium disabled:opacity-50 transition-colors duration-150"
                    >
                      {isSubmittingReview ? 'Submitting...' : 'Anchor Audit'}
                    </button>
                  </div>
                </div>

                <div className="bg-inset p-4 rounded-sm border border-ink/15 max-h-64 overflow-y-auto space-y-3">
                  {isLoadingReviews ? (
                    <SkeletonCardList count={2} />
                  ) : reviews.length === 0 ? (
                    <div className="text-center py-4 text-ink-muted text-xs font-mono">
                      No civic audits recorded yet.
                    </div>
                  ) : (
                    reviews.map((review) => (
                      <div key={review.id} className="border-b border-ink/10 pb-3 last:border-0 last:pb-0 space-y-1.5">
                        <div className="flex justify-between items-center gap-2">
                          <span className="text-[11px] font-mono text-ink-secondary bg-stone px-2 py-0.5 rounded-xs border border-ink/10">
                            {review.anonymous_voter_id}
                          </span>
                          <span
                            className={`text-[11px] font-mono px-2 py-0.5 rounded-xs border ${
                              review.is_verified
                                ? 'bg-pine-soft text-pine-ink border-pine/25'
                                : 'bg-ochre-soft text-ochre-ink border-ochre/25'
                            }`}
                          >
                            {review.is_verified ? 'VERIFIED' : 'PENDING AUDIT'}
                          </span>
                        </div>
                        <p className="text-xs text-ink leading-relaxed">{review.review_text}</p>
                        {review.proof_url && (
                          <a
                            href={review.proof_url}
                            target="_blank"
                            rel="noreferrer"
                            className="inline-block text-xs text-pine-ink font-medium underline"
                          >
                            Inspect Evidence Link
                          </a>
                        )}
                      </div>
                    ))
                  )}
                </div>
              </section>
            </div>
          </div>
        </div>

        <div className="px-6 py-4 bg-stone border-t border-ink/15 flex justify-end gap-3 shrink-0">
          <button
            type="button"
            onClick={onClose}
            className="px-4 py-2 rounded-sm text-xs font-medium text-ink-secondary bg-inset border border-ink/20 hover:bg-paper transition-colors duration-150"
          >
            Close
          </button>
          <button
            type="button"
            onClick={() => onVote(candidate)}
            className="px-5 py-2 bg-pine hover:bg-pine-hover text-on-accent rounded-sm text-xs font-medium transition-colors duration-150"
          >
            Authorize Zero-Knowledge Vote
          </button>
        </div>
      </div>
    </div>
  );
}
