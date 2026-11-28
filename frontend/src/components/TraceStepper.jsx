import React from 'react';
import { CheckCircle2, Clock, AlertCircle } from 'lucide-react';

const STEP_LABELS = {
  validate_input: '1. Input Validation',
  screen_input_for_injection: '2. Input Screening (Guardrail)',
  extract_entities_and_indicators: '3. Entity Extraction',
  build_retrieval_query: '4. Query Construction',
  retrieve_attack_context: '5. ATT&CK Retrieval',
  retrieve_d3fend_context: '6. D3FEND Retrieval',
  rank_and_deduplicate_candidates: '7. Candidate Ranking',
  screen_retrieved_context: '8. Context Screening (Guardrail)',
  evaluate_evidence_gaps: 'Evidence Assessment',
  decide_investigation: 'Investigation Decision',
  plan_investigation: 'Investigation Planning',
  validate_investigation_plan: 'Plan Validation',
  execute_investigation: 'Targeted Retrieval',
  build_grounded_prompt: 'Prompt Construction',
  generate_structured_report: 'Report Synthesis',
  validate_report_and_citations: 'Citation Validation',
  validate_output_safety: 'Output Safety (Guardrail)',
  handle_security_review: 'Security Review',
  handle_insufficient_evidence_or_model_error: 'Insufficient Evidence Brief',
  persist_report_and_trace: 'Persistence & Trace',
};

export const TraceStepper = ({ traceSteps = [] }) => {
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '4px' }}>
        <div style={{ fontSize: '12px', fontWeight: '700', textTransform: 'uppercase', color: 'var(--text-muted)' }}>
          LangGraph Agentic Workflow Stepper ({traceSteps.length} nodes executed)
        </div>
        <div style={{ fontSize: '11px', color: 'var(--text-muted)' }}>
          Total Latency: {Math.round(traceSteps.reduce((acc, s) => acc + (s.duration_ms || 0), 0))}ms
        </div>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))', gap: '8px' }}>
        {traceSteps.map((step, idx) => {
          const isSuccess = step.status === 'SUCCESS' || step.status === 'COMPLETED';
          const isFailed = step.status === 'FAILED' || step.status === 'ERROR';
          const isWarning = step.status === 'WARNING';
          const label = STEP_LABELS[step.step_name] || step.step_name;

          return (
            <div
              key={idx}
              title={`Step: ${step.step_name}\nStatus: ${step.status}\nDuration: ${step.duration_ms}ms`}
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: '8px',
                padding: '8px 10px',
                borderRadius: '6px',
                backgroundColor: 'var(--bg-surface-alt)',
                border: isFailed
                  ? '1px solid var(--accent-danger)'
                  : isWarning
                  ? '1px solid var(--accent-warning)'
                  : '1px solid var(--border-color)',
                fontSize: '11.5px',
              }}
            >
              {isSuccess ? (
                <CheckCircle2 size={14} color="var(--accent-success)" style={{ flexShrink: 0 }} />
              ) : isFailed ? (
                <AlertCircle size={14} color="var(--accent-danger)" style={{ flexShrink: 0 }} />
              ) : isWarning ? (
                <AlertCircle size={14} color="var(--accent-warning)" style={{ flexShrink: 0 }} />
              ) : (
                <Clock size={14} color="var(--text-muted)" style={{ flexShrink: 0 }} />
              )}
              <div style={{ flex: 1, minWidth: 0 }}>
                <div style={{ fontWeight: '600', color: 'var(--text-main)', whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>
                  {label}
                </div>
                <div style={{ fontSize: '10.5px', color: 'var(--text-muted)' }}>
                  {step.duration_ms}ms • {step.status}
                </div>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
};

export default TraceStepper;
