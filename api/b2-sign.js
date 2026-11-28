const crypto = require('crypto');

const B2_KEY_ID = process.env.B2_KEY_ID || '005a88cca39368c0000000001';
const B2_APP_KEY = process.env.B2_APP_KEY || 'K005AfVv2PUSqs0PQkiLBKNrE0noWis';
const B2_BUCKET = process.env.B2_BUCKET || 'Orzvault-files-2026';
const B2_ENDPOINT = process.env.B2_ENDPOINT || 's3.us-east-005.backblazeb2.com';
const B2_REGION = B2_ENDPOINT.split('.')[1] || 'us-east-005';

let corsConfigured = false;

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

async function ensureBucketCors() {
  if (corsConfigured) return;
  try {
    const corsXml = [
      '<CORSConfiguration xmlns="[http://s3.amazonaws.com/doc/2006-03-01/](http://s3.amazonaws.com/doc/2006-03-01/)">',
      '  <CORSRule>',
      '    <AllowedOrigin>*</AllowedOrigin>',
      '    <AllowedMethod>GET</AllowedMethod>',
      '    <AllowedMethod>PUT</AllowedMethod>',
      '    <AllowedMethod>POST</AllowedMethod>',
      '    <AllowedMethod>HEAD</AllowedMethod>',
      '    <AllowedHeader>*</AllowedHeader>',
      '    <ExposeHeader>ETag</ExposeHeader>',
      '    <MaxAgeSeconds>3600</MaxAgeSeconds>',
      '  </CORSRule>',
      '</CORSConfiguration>',
    ].join('\n');

    const now = new Date();
    const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, '');
    const dateStamp = amzDate.slice(0, 8);
    const host = `${B2_BUCKET}.${B2_ENDPOINT}`;
    const payloadHash = sha256Hex(corsXml);
    const contentMd5 = crypto.createHash('md5').update(corsXml, 'utf8').digest('base64');

    const canonicalHeaders =
      `content-md5:${contentMd5}\n` +
      `host:${host}\n` +
      `x-amz-content-sha256:${payloadHash}\n` +
      `x-amz-date:${amzDate}\n`;
    const signedHeaders = 'content-md5;host;x-amz-content-sha256;x-amz-date';

    const canonicalRequest = [
      'PUT',
      '/',
      'cors=',
      canonicalHeaders,
      signedHeaders,
      payloadHash,
    ].join('\n');

    const credentialScope = `${dateStamp}/${B2_REGION}/s3/aws4_request`;
    const stringToSign = [
      'AWS4-HMAC-SHA256',
      amzDate,
      credentialScope,
      sha256Hex(canonicalRequest),
    ].join('\n');

    const signingKey = getSignatureKey(B2_APP_KEY, dateStamp, B2_REGION, 's3');
    const signature = crypto.createHmac('sha256', signingKey).update(stringToSign, 'utf8').digest('hex');
    const authorization = `AWS4-HMAC-SHA256 Credential=${B2_KEY_ID}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;

    const resp = await fetch(`https://${host}/?cors=`, {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/xml',
        'Content-MD5': contentMd5,
        'x-amz-content-sha256': payloadHash,
        'x-amz-date': amzDate,
        Authorization: authorization,
      },
      body: corsXml,
    });

    if (resp.ok) {
      corsConfigured = true;
    }
  } catch (_) {
    // Non-fatal if bucket CORS was already set manually
  }
}

module.exports = async function handler(req, res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');

  if (req.method === 'OPTIONS') {
    return res.status(200).end();
  }

  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method Not Allowed' });
  }

  try {
    await ensureBucketCors();

    const body = typeof req.body === 'string' ? JSON.parse(req.body) : req.body || {};
    const rawName = String(body.fileName || 'resource.pdf').replace(/[^a-zA-Z0-9._-]/g, '_');
    const folder = String(body.folder || 'general').replace(/[^a-zA-Z0-9_-]/g, '_');
    const contentType = String(body.contentType || 'application/octet-stream');

    const objectKey = `${folder}/${Date.now()}_${Math.random().toString(36).slice(2, 8)}_${rawName}`;
    const encodedKey = encodeS3Path(objectKey);

    const now = new Date();
    const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, '');
    const dateStamp = amzDate.slice(0, 8);
    const host = `${B2_BUCKET}.${B2_ENDPOINT}`;
    const credentialScope = `${dateStamp}/${B2_REGION}/s3/aws4_request`;
    const credential = `${B2_KEY_ID}/${credentialScope}`;
    const expires = '900';

    const queryParams = [
      ['X-Amz-Algorithm', 'AWS4-HMAC-SHA256'],
      ['X-Amz-Credential', credential],
      ['X-Amz-Date', amzDate],
      ['X-Amz-Expires', expires],
      ['X-Amz-SignedHeaders', 'content-type;host'],
    ]
      .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
      .sort()
      .join('&');

    const canonicalHeaders = `content-type:${contentType}\nhost:${host}\n`;
    const canonicalRequest = [
      'PUT',
      `/${encodedKey}`,
      queryParams,
      canonicalHeaders,
      'content-type;host',
      'UNSIGNED-PAYLOAD',
    ].join('\n');

    const stringToSign = [
      'AWS4-HMAC-SHA256',
      amzDate,
      credentialScope,
      sha256Hex(canonicalRequest),
    ].join('\n');

    const signingKey = getSignatureKey(B2_APP_KEY, dateStamp, B2_REGION, 's3');
    const signature = crypto.createHmac('sha256', signingKey).update(stringToSign, 'utf8').digest('hex');

    const uploadUrl = `https://${host}/${encodedKey}?${queryParams}&X-Amz-Signature=${signature}`;
    const publicUrl = `https://${host}/${encodedKey}`;

    return res.status(200).json({
      uploadUrl,
      publicUrl,
      objectKey,
    });
  } catch (err) {
    return res.status(500).json({ error: err.message || 'Failed to sign Backblaze upload URL' });
  }
};
