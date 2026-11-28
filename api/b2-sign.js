import crypto from 'crypto';

const B2_KEY_ID = process.env.B2_KEY_ID || '005a88cca39368c0000000001';
const B2_APP_KEY = process.env.B2_APP_KEY || 'K005AfVv2PUSqs0PQkiLBKNrE0noWis';
const B2_BUCKET = process.env.B2_BUCKET || 'Orzvault-files-2026';
const B2_ENDPOINT = process.env.B2_ENDPOINT || 's3.us-east-005.backblazeb2.com';
const B2_REGION = 'us-east-005';

function hmac(key, str) {
  return crypto.createHmac('sha256', key).update(str, 'utf8').digest();
}

function sha256Hex(data) {
  return crypto.createHash('sha256').update(data).digest('hex');
}

function getSignatureKey(secretKey, dateStamp, regionName, serviceName) {
  const kDate = hmac('AWS4' + secretKey, dateStamp);
  const kRegion = hmac(kDate, regionName);
  const kService = hmac(kRegion, serviceName);
  return hmac(kService, 'aws4_request');
}

function encodeS3Path(key) {
  return key
    .split('/')
    .map((seg) => encodeURIComponent(seg).replace(/[!'()*]/g, (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase()))
    .join('/');
}

async function configureCorsOnce() {
  try {
    const basicAuth = Buffer.from(`${B2_KEY_ID}:${B2_APP_KEY}`).toString('base64');
    const authRes = await fetch('https://api.backblazeb2.com/b2api/v2/b2_authorize_account', {
      headers: { Authorization: `Basic ${basicAuth}` }, }); if (!authRes.ok) return; const auth = await authRes.json();  const listRes = await fetch(`${auth.apiUrl}/b2api/v2/b2_list_buckets`, {
      method: 'POST',
      headers: { Authorization: auth.authorizationToken, 'Content-Type': 'application/json' },
      body: JSON.stringify({ accountId: auth.accountId, bucketName: B2_BUCKET }),
    });
    if (!listRes.ok) return;
    const { buckets } = await listRes.json();
    const bucket = (buckets || []).find((b) => b.bucketName === B2_BUCKET);
    if (!bucket) return;

    await fetch(`${auth.apiUrl}/b2api/v2/b2_update_bucket`, { method: 'POST', headers: { Authorization: auth.authorizationToken, 'Content-Type': 'application/json' }, body: JSON.stringify({ accountId: auth.accountId, bucketId: bucket.bucketId, revision: bucket.revision, corsRules: [ { corsRuleName: 'allowOrzvaultS3AndNative', allowedOrigins: ['https://orzvault.vercel.app', 'https://*', 'http://localhost:3000'], allowedOperations: ['s3_put', 's3_get', 's3_head', 'b2_upload_file', 'b2_download_file_by_name'], allowedHeaders: ['content-type', 'x-amz-content-sha256', 'x-amz-date', 'authorization', 'x-bz-file-name', 'x-bz-content-sha1'], exposeHeaders: ['ETag', 'x-bz-content-sha1'], maxAgeSeconds: 3600, }, ], }), }); } catch (_) {} }  export default async function handler(req, res) { res.setHeader('Access-Control-Allow-Origin', '*'); res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS'); res.setHeader('Access-Control-Allow-Headers', 'Content-Type');  if (req.method === 'OPTIONS') return res.status(200).end(); if (req.method !== 'POST') return res.status(405).json({ error: 'Method Not Allowed' });  try { await configureCorsOnce();  const body = typeof req.body === 'string' ? JSON.parse(req.body \vert{}\vert{} '{}') : req.body \vert{}\vert{} {}; const rawName = String(body.fileName \vert{}\vert{} 'resource.pdf').replace(/[^a-zA-Z0-9._-]/g, '_'); const folder = String(body.folder \vert{}\vert{} 'general').replace(/[^a-zA-Z0-9_-]/g, '_'); const contentType = String(body.contentType \vert{}\vert{} 'application/octet-stream');  const objectKey = `${folder}/${Date.now()}_${Math.random().toString(36).slice(2, 8)}_${rawName}`; const encodedKey = encodeS3Path(objectKey);  const now = new Date(); const amzDate = now.toISOString().replace(/[:-]\vert{}\.\d{3}/g, ''); const dateStamp = amzDate.slice(0, 8); const host = `${B2_BUCKET}.${B2_ENDPOINT}`; const credentialScope = `${dateStamp}/${B2_REGION}/s3/aws4_request`; const credential = `${B2_KEY_ID}/${credentialScope}`;  const queryParams = [ ['X-Amz-Algorithm', 'AWS4-HMAC-SHA256'], ['X-Amz-Credential', credential], ['X-Amz-Date', amzDate], ['X-Amz-Expires', '900'], ['X-Amz-SignedHeaders', 'content-type;host'], ] .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`) .sort() .join('&');  const canonicalHeaders = `content-type:${contentType}\nhost:${host}\n`; const canonicalRequest = [ 'PUT', `/${encodedKey}`,
      queryParams,
      canonicalHeaders,
      'content-type;host',
      'UNSIGNED-PAYLOAD',
    ].join('\n');

    const stringToSign = ['AWS4-HMAC-SHA256', amzDate, credentialScope, sha256Hex(canonicalRequest)].join('\n');
    const signingKey = getSignatureKey(B2_APP_KEY, dateStamp, B2_REGION, 's3');
    const signature = crypto.createHmac('sha256', signingKey).update(stringToSign, 'utf8').digest('hex');

    return res.status(200).json({
      uploadUrl: `https://${host}/${encodedKey}?${queryParams}&X-Amz-Signature=${signature}`,
      publicUrl: `https://f005.backblazeb2.com/file/${B2_BUCKET}/${encodedKey}`,
      objectKey,
    });
  } catch (err) {
    return res.status(500).json({ error: String(err && err.message ? err.message : err) });
  }
                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    }
