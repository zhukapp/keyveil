import type { ProblemDetails } from '@keyveil/shared';

export class KeyveilProxyError extends Error {
  readonly status: number;
  readonly code: string;
  readonly requestId: string;
  readonly approvalId?: string;
  readonly problem: ProblemDetails;

  constructor(problem: ProblemDetails) {
    const summary = problem.detail
      ? `${problem.title}: ${problem.detail}`
      : problem.title || `Keyveil proxy error (${problem.code})`;
    super(summary);
    this.name = 'KeyveilProxyError';
    this.status = problem.status;
    this.code = problem.code;
    this.requestId = problem.requestId;
    this.approvalId = problem.approvalId;
    this.problem = problem;
    Object.setPrototypeOf(this, new.target.prototype);
  }

  get isApprovalRequired(): boolean {
    return (
      this.code === 'approval_required' ||
      this.status === 202 ||
      Boolean(this.approvalId)
    );
  }
}
