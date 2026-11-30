export interface ScanOptions {
  sessionId?: string;
  metadata?: Record<string, any>;
}

export interface ScanResult {
  scanId: string;
  action: 'ALLOW' | 'BLOCK' | 'REVIEW';
  riskScore: number;
  severity: 'INFO' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  threatCategory: string | null;
  reasons: string[];
  latencyMs: number;
  timestamp: string;
  isBlocked: boolean;
  isFlagged: boolean;
}

export interface PromptGuardClientOptions {
  apiKey: string;
  baseUrl?: string;
  timeout?: number;
}

export declare class PromptGuardClient {
  constructor(options: PromptGuardClientOptions | string);
  scan(prompt: string, options?: ScanOptions): Promise<ScanResult>;
  isInjection(prompt: string): Promise<boolean>;
}

export declare class PromptGuardError extends Error {
  statusCode?: number | null;
  errorCode?: string | null;
}

export declare class PromptGuardRateLimitError extends PromptGuardError {
  retryAfter: number;
}

export declare class PromptGuardAutoBlockedError extends PromptGuardError {
  reason?: string | null;
}

export declare function verifyWebhookSignature(
  payload: string | Buffer,
  signatureHeader: string,
  secret: string,
  maxDriftSeconds?: number
): boolean;
