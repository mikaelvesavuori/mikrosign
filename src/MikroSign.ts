import * as crypto from 'node:crypto';

/**
 * @description Pattern for an RFC 7230 token (valid HTTP method characters).
 * Restricting the method ensures the canonical string cannot be forged by
 * smuggling the field delimiter into another position.
 */
const METHOD_PATTERN = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;

/**
 * @description Pattern for a hex-encoded string with an even number of characters.
 */
const HEX_PATTERN = /^(?:[0-9a-fA-F]{2})+$/;

/**
 * @description Sentinel used to replace circular references when canonicalizing a body.
 * Deliberately a string: parsed JSON (the transport format) can never produce
 * a circular structure, so the sentinel cannot shadow real data in practice.
 */
const CIRCULAR_SENTINEL = '[Circular]';

/**
 * @description MikroSign is a lightweight HMAC request signing library.
 */
export class MikroSign {
  private readonly secret: string;
  private readonly algorithm: string;
  private readonly maxTimestampAgeMs: number;

  /**
   * @description Initialize a new MikroSign instance.
   *
   * @param secret The shared secret key used for signing. Must be a non-empty string.
   * @param options Configuration options.
   *
   * Throws if the secret is empty or the algorithm is not supported by the runtime.
   */
  constructor(
    secret: string,
    options: {
      algorithm?: string;
      maxTimestampAgeMs?: number;
    } = {}
  ) {
    if (!secret || secret.trim() === '') {
      throw new Error('Secret key cannot be empty');
    }

    const algorithm = (options.algorithm ?? 'sha256').toLowerCase();
    const supportedAlgorithms = crypto.getHashes();
    if (!supportedAlgorithms.includes(algorithm)) {
      throw new Error(
        `Unsupported algorithm: "${algorithm}". Supported algorithms: ${supportedAlgorithms.join(', ')}`
      );
    }

    this.secret = secret;
    this.algorithm = algorithm;
    this.maxTimestampAgeMs = options.maxTimestampAgeMs ?? 5 * 60 * 1000; // Default: 5 minutes
  }

  /**
   * @description Creates a signed request.
   *
   * @param method HTTP method (GET, POST, etc.). Must consist of RFC 7230 token characters.
   * @param path API endpoint path.
   * @param body Request body (will be JSON stringified if not a string).
   * @returns Signature data to be sent with the request.
   *
   * Throws if the method is invalid, or the body cannot be serialized to JSON.
   */
  public sign(
    method: string,
    path: string,
    body: any
  ): {
    timestamp: number;
    signature: string;
  } {
    if (typeof method !== 'string' || !METHOD_PATTERN.test(method)) {
      throw new Error('Method must be a non-empty RFC 7230 token (e.g. GET, POST, DELETE)');
    }

    const timestamp = Date.now();

    const stringToSign = this.generateStringToSign(method, path, body, timestamp);

    const signature = crypto
      .createHmac(this.algorithm, this.secret)
      .update(stringToSign)
      .digest('hex');

    return {
      timestamp,
      signature
    };
  }

  /**
   * @description Verifies the signature of an incoming request.
   * This method never throws: any malformed input simply yields `false`.
   *
   * @param method HTTP method from the request.
   * @param path API path from the request.
   * @param body Parsed request body.
   * @param timestamp Timestamp from request headers.
   * @param signature Signature from request headers.
   * @returns `true` if the signature is valid, `false` otherwise.
   */
  public verify(
    method: string,
    path: string,
    body: any,
    timestamp: number,
    signature: string
  ): boolean {
    if (typeof timestamp !== 'number' || !Number.isFinite(timestamp)) return false;

    const now = Date.now();

    const CLOCK_DRIFT_ALLOWANCE = 30 * 1000; // 30 seconds
    if (timestamp > now + CLOCK_DRIFT_ALLOWANCE) return false;

    if (now - timestamp > this.maxTimestampAgeMs) return false;

    if (typeof signature !== 'string' || !HEX_PATTERN.test(signature)) return false;

    if (typeof method !== 'string' || !METHOD_PATTERN.test(method)) return false;

    let stringToSign: string;
    try {
      stringToSign = this.generateStringToSign(method, path, body, timestamp);
    } catch (_error) {
      // A body that cannot be canonicalized can never produce a valid signature.
      return false;
    }

    const expectedSignature = crypto
      .createHmac(this.algorithm, this.secret)
      .update(stringToSign)
      .digest('hex');

    const signatureBuffer = Buffer.from(signature, 'hex');
    const expectedSignatureBuffer = Buffer.from(expectedSignature, 'hex');

    if (signatureBuffer.length !== expectedSignatureBuffer.length) return false;

    return crypto.timingSafeEqual(signatureBuffer, expectedSignatureBuffer);
  }

  /**
   * @description Generates the canonical string to be signed.
   * Format: `METHOD;PATH;TIMESTAMP;BODY_HASH`
   */
  private generateStringToSign(
    method: string,
    path: string,
    body: unknown,
    timestamp: number
  ): string {
    let bodyString = '';

    if (body !== undefined && body !== null) {
      if (typeof body === 'string') {
        bodyString = body;
      } else {
        // Sort object keys for consistent serialization and replace circular
        // references with a sentinel so both signing and verification always
        // agree on the canonical form (and verification never throws).
        const canonical = this.sortObjectKeys(body, new Set());
        bodyString = JSON.stringify(canonical) ?? '';
      }
    }

    const normalizedPath =
      typeof path === 'string' ? (path.startsWith('/') ? path : `/${path}`) : '/';

    return [
      method.toUpperCase(),
      normalizedPath,
      timestamp.toString(),
      crypto.createHash('sha256').update(bodyString).digest('hex')
    ].join(';');
  }

  /**
   * @description Recursively sort object keys for consistent serialization.
   * Circular references are replaced with a sentinel value. A `seen` set
   * tracks ancestors so shared (but non-circular) references still serialize fully.
   */
  private sortObjectKeys(value: unknown, seen: Set<object>): unknown {
    if (Array.isArray(value)) {
      if (seen.has(value)) return CIRCULAR_SENTINEL;
      seen.add(value);
      const result = value.map((item) => this.sortObjectKeys(item, seen));
      seen.delete(value);
      return result;
    }

    if (typeof value === 'object' && value !== null) {
      if (seen.has(value)) return CIRCULAR_SENTINEL;
      seen.add(value);
      const sorted = Object.keys(value)
        .sort()
        .reduce<Record<string, unknown>>((result, key) => {
          // Use a null-prototype record so keys like "__proto__" cannot
          // pollute the accumulator's prototype.
          result[key] = this.sortObjectKeys((value as Record<string, unknown>)[key], seen);
          return result;
        }, Object.create(null));
      seen.delete(value);
      return sorted;
    }

    if (typeof value === 'bigint') return value.toString();

    return value;
  }
}
