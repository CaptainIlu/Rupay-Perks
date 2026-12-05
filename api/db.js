import crypto from 'crypto';
import { put, get, list } from '@vercel/blob';

const TOKEN_TTL_MS = 30 * 24 * 60 * 60 * 1000; // 30 days (invalidated immediately if SITE_PASSWORD changes)
const BLOB_FILENAME = 'rupay-perks-data.json';

function sha256Buf(str) {
  return crypto.createHash('sha256').update(String(str || ''), 'utf8').digest();
}

function safeEqualString(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  return crypto.timingSafeEqual(sha256Buf(a), sha256Buf(b));
}

function mintVaultToken(secret) {
  const expiresAt = String(Date.now() + TOKEN_TTL_MS);
  const nonce = crypto.randomBytes(16).toString('hex');
  const sig = crypto
    .createHmac('sha256', secret)
    .update(`${expiresAt}:${nonce}`, 'utf8')
    .digest('hex');
  return `${expiresAt}.${nonce}.${sig}`;
}

function verifyVaultToken(tokenStr, secret) {
  if (!tokenStr || typeof tokenStr !== 'string' || !secret) return false;
  const parts = tokenStr.trim().split('.');
  if (parts.length !== 3) return false;
  const [expiresAtStr, nonce, sig] = parts;
  if (!/^\d+$/.test(expiresAtStr) || !/^[0-9a-f]{32}$/i.test(nonce) || !/^[0-9a-f]{64}$/i.test(sig)) {
    return false;
  }
  const expiresAt = Number(expiresAtStr);
  if (!Number.isFinite(expiresAt) || Date.now() > expiresAt) return false;

  const expectedSig = crypto
    .createHmac('sha256', secret)
    .update(`${expiresAtStr}:${nonce}`, 'utf8')
    .digest('hex');

  try {
    return crypto.timingSafeEqual(Buffer.from(sig, 'hex'), Buffer.from(expectedSig, 'hex'));
  } catch (_) {
    return false;
  }
}

function isRequestAuthenticated(req, sitePassword) {
  if (!sitePassword) return false;
  const vaultToken = req.headers['x-vault-token'];
  if (typeof vaultToken === 'string' && verifyVaultToken(vaultToken, sitePassword)) {
    return true;
  }
  const directPw = req.headers['x-site-password'];
  if (typeof directPw === 'string' && directPw.length > 0 && safeEqualString(directPw, sitePassword)) {
    return true;
  }
  return false;
}

function getAction(req) {
  try {
    const url = new URL(req.url || '', 'http://localhost');
    return url.searchParams.get('action') || '';
  } catch (_) {
    return (req.query && req.query.action) ? String(req.query.action) : '';
  }
}

export default async function handler(req, res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader(
    'Access-Control-Allow-Headers',
    'Content-Type, Authorization, x-blob-token, x-vault-token, x-site-password, x-vault-passphrase, x-updated-at'
  );
  res.setHeader('Cache-Control', 'no-store');

  if (req.method === 'OPTIONS') {
    return res.status(200).end();
  }

  const sitePassword = process.env.SITE_PASSWORD || '';
  const action = getAction(req);

  // Public auth status check (never returns DB contents or secret)
  if (req.method === 'GET' && action === 'auth-status') {
    if (!sitePassword) {
      return res.status(200).json({ passwordConfigured: false, authenticated: false });
    }
    return res.status(200).json({
      passwordConfigured: true,
      authenticated: isRequestAuthenticated(req, sitePassword)
    });
  }

  // Password login endpoint
  if (req.method === 'POST' && action === 'login') {
    if (!sitePassword) {
      return res.status(503).json({
        authenticated: false,
        passwordConfigured: false,
        error: 'SITE_PASSWORD is not configured in Vercel Environment Variables yet.'
      });
    }

    let body = req.body;
    if (typeof body === 'string') {
      try {
        body = JSON.parse(body);
      } catch (_) {
        body = {};
      }
    }
    const candidate = body && typeof body.password === 'string' ? body.password : '';

    if (!candidate || !safeEqualString(candidate, sitePassword)) {
      await new Promise(resolve => setTimeout(resolve, 350));
      return res.status(401).json({
        authenticated: false,
        passwordConfigured: true,
        error: 'Incorrect password. Please try again.'
      });
    }

    const token = mintVaultToken(sitePassword);
    return res.status(200).json({
      authenticated: true,
      passwordConfigured: true,
      token
    });
  }

  // Require valid SITE_PASSWORD configuration and authentication for all database reads & writes
  if (!sitePassword) {
    return res.status(503).json({
      passwordConfigured: false,
      error: 'SITE_PASSWORD environment variable is not configured in Vercel.'
    });
  }

  if (!isRequestAuthenticated(req, sitePassword)) {
    return res.status(401).json({
      unauthorized: true,
      error: 'Authentication required. Please unlock with your vault password.'
    });
  }

  const authHeader = req.headers.authorization || req.headers['x-blob-token'];
  const clientToken = (authHeader && typeof authHeader === 'string')
    ? (authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : authHeader.trim())
    : null;
  const token = process.env.BLOB_READ_WRITE_TOKEN || clientToken;
  if (!token) {
    return res.status(500).json({
      error: 'Vercel Blob storage is not connected. Either connect your Blob store to project in Vercel & redeploy, or paste the Blob Token in Settings.'
    });
  }

  // Helper to read blob text and metadata
  async function readBlobContent() {
    try {
      const getRes = await get(BLOB_FILENAME, { access: 'private', useCache: false, token });
      if (getRes && getRes.stream) {
        const text = await new Response(getRes.stream).text();
        return {
          text,
          updatedAt: getRes.blob?.uploadedAt || new Date().toISOString(),
          size: getRes.blob?.size || text.length
        };
      }
    } catch (_) {}

    const { blobs } = await list({ prefix: BLOB_FILENAME, token });
    const matched = blobs.find(b => b.pathname === BLOB_FILENAME) || blobs[0];
    if (!matched) return null;

    const blobHeaders = {};
    if (token) blobHeaders['Authorization'] = `Bearer ${token}`;
    const targetUrl = matched.downloadUrl || matched.url;
    const blobRes = await fetch(targetUrl + (targetUrl.includes('?') ? '&' : '?') + 't=' + Date.now(), {
      headers: blobHeaders,
      cache: 'no-store'
    });
    if (!blobRes.ok) throw new Error(`Failed to fetch blob content: ${blobRes.status} ${blobRes.statusText}`);
    const text = await blobRes.text();
    return {
      text,
      updatedAt: matched.uploadedAt,
      size: matched.size
    };
  }

  // GET: Fetch the latest database from Vercel Blob
  if (req.method === 'GET') {
    try {
      const blobResult = await readBlobContent();
      if (!blobResult || !blobResult.text) {
        return res.status(404).json({
          error: 'No database found in Blob storage yet.',
          empty: true
        });
      }

      let parsed;
      try {
        parsed = JSON.parse(blobResult.text);
      } catch (_) {
        parsed = blobResult.text;
      }

      // Seamlessly unwrap legacy _security envelope if upgrading from the old PIN lock
      if (parsed && typeof parsed === 'object' && parsed._security && parsed.data !== undefined) {
        const payloadData = parsed.data;
        const dataUpdatedAt = (payloadData && typeof payloadData === 'object' && payloadData.updatedAt)
          ? payloadData.updatedAt
          : (parsed.updatedAt || blobResult.updatedAt);
        return res.status(200).json({
          data: payloadData,
          updatedAt: dataUpdatedAt,
          blobUploadedAt: blobResult.updatedAt,
          size: blobResult.size
        });
      }

      const dataUpdatedAt = (parsed && typeof parsed === 'object' && parsed.updatedAt)
        ? parsed.updatedAt
        : blobResult.updatedAt;
      return res.status(200).json({
        data: parsed,
        updatedAt: dataUpdatedAt,
        blobUploadedAt: blobResult.updatedAt,
        size: blobResult.size
      });
    } catch (err) {
      console.error('Blob GET error:', err);
      return res.status(500).json({ error: err.message || 'Failed to read from Blob storage' });
    }
  }

  // POST: Write database to Vercel Blob
  if (req.method === 'POST') {
    try {
      let body = req.body;
      if (!body) {
        return res.status(400).json({ error: 'Request body is required.' });
      }

      let parsedBody = typeof body === 'string' ? JSON.parse(body) : body;
      const effectiveUpdatedAt = req.headers['x-updated-at'] || parsedBody.updatedAt || parsedBody.data?.updatedAt || new Date().toISOString();

      const payloadToSave = parsedBody.data || parsedBody;
      if (payloadToSave && typeof payloadToSave === 'object') {
        payloadToSave.updatedAt = effectiveUpdatedAt;
      }
      const contentToSave = JSON.stringify(payloadToSave, null, 2);

      const blob = await put(BLOB_FILENAME, contentToSave, {
        access: 'private',
        addRandomSuffix: false,
        allowOverwrite: true,
        contentType: 'application/json',
        token
      });

      return res.status(200).json({
        success: true,
        url: blob.url,
        updatedAt: effectiveUpdatedAt,
        blobUploadedAt: blob.uploadedAt,
        size: contentToSave.length
      });
    } catch (err) {
      console.error('Blob POST error:', err);
      return res.status(500).json({ error: err.message || 'Failed to write to Blob storage' });
    }
  }

  return res.status(405).json({ error: 'Method not allowed' });
}
