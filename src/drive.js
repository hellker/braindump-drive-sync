"use strict";

const { randomUuid } = require("./crypto.js");

const DEVICE_CODE_URL = "https://oauth2.googleapis.com/device/code";
const TOKEN_URL = "https://oauth2.googleapis.com/token";
const DRIVE_SCOPE = "https://www.googleapis.com/auth/drive.file";
const DRIVE_API = "https://www.googleapis.com/drive/v3";
const DRIVE_UPLOAD_API = "https://www.googleapis.com/upload/drive/v3";
const FOLDER_MIME = "application/vnd.google-apps.folder";
const MULTIPART_THRESHOLD = 4 * 1024 * 1024;
const RESUMABLE_CHUNK_SIZE = 4 * 1024 * 1024;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

function normalizeHeaders(headers) {
  const out = {};
  if (!headers) return out;
  if (typeof headers.forEach === "function" && typeof headers.get === "function") {
    headers.forEach((value, key) => {
      out[String(key).toLowerCase()] = String(value);
    });
    return out;
  }
  if (typeof headers === "object") {
    for (const key of Object.keys(headers)) {
      if (headers[key] !== undefined && headers[key] !== null) {
        out[key.toLowerCase()] = String(headers[key]);
      }
    }
  }
  return out;
}

function getHeader(headers, name) {
  if (!headers || !name) return null;
  const target = String(name).toLowerCase();
  if (typeof headers.get === "function") {
    const val = headers.get(name);
    if (val !== null && val !== undefined) return String(val);
    const valLower = headers.get(target);
    return valLower !== null && valLower !== undefined ? String(valLower) : null;
  }
  for (const key of Object.keys(headers)) {
    if (key.toLowerCase() === target) {
      return headers[key] !== undefined && headers[key] !== null ? String(headers[key]) : null;
    }
  }
  return null;
}

function toArrayBuffer(body) {
  if (body instanceof ArrayBuffer) return body;
  if (body instanceof Uint8Array) {
    return body.buffer.slice(body.byteOffset, body.byteOffset + body.byteLength);
  }
  if (ArrayBuffer.isView(body)) {
    return body.buffer.slice(body.byteOffset, body.byteOffset + body.byteLength);
  }
  return body;
}

function concatBytes(chunks) {
  let total = 0;
  for (let i = 0; i < chunks.length; i++) {
    total += chunks[i].byteLength;
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (let i = 0; i < chunks.length; i++) {
    out.set(chunks[i], offset);
    offset += chunks[i].byteLength;
  }
  return out;
}

function formEncode(params) {
  const sp = new URLSearchParams();
  for (const key of Object.keys(params)) {
    if (params[key] !== undefined && params[key] !== null && params[key] !== "") {
      sp.set(key, String(params[key]));
    }
  }
  return sp.toString();
}

function safeParseJson(text) {
  if (typeof text !== "string" || text.trim() === "") return null;
  try {
    return JSON.parse(text);
  } catch (_err) {
    return null;
  }
}

function responseText(res) {
  if (typeof res.text === "string") return res.text;
  if (res.arrayBuffer) return textDecoder.decode(new Uint8Array(res.arrayBuffer));
  return "";
}

function responseJson(res) {
  if (res && res.json !== undefined && res.json !== null) return res.json;
  return safeParseJson(responseText(res));
}

function createFetchAdapter(fetchImpl) {
  const doFetch = fetchImpl || globalThis.fetch;
  if (typeof doFetch !== "function") {
    throw new Error("Fetch API is unavailable");
  }
  return async function httpRequest({ url, method = "GET", headers = {}, body }) {
    const reqInit = { method, headers: { ...headers } };
    if (body !== undefined && body !== null) {
      reqInit.body = body instanceof Uint8Array || body instanceof ArrayBuffer ? body : String(body);
    }
    const res = await doFetch(url, reqInit);
    const arrayBuffer = await res.arrayBuffer();
    const normHeaders = normalizeHeaders(res.headers);
    let cachedText;
    let cachedJson;
    return {
      status: res.status,
      headers: normHeaders,
      arrayBuffer,
      get text() {
        if (cachedText === undefined) {
          cachedText = textDecoder.decode(new Uint8Array(arrayBuffer));
        }
        return cachedText;
      },
      get json() {
        if (cachedJson === undefined) {
          cachedJson = safeParseJson(this.text);
        }
        return cachedJson;
      }
    };
  };
}

function createObsidianRequestAdapter(requestUrl) {
  if (typeof requestUrl !== "function") {
    throw new Error("Obsidian requestUrl function is required");
  }
  return async function httpRequest({ url, method = "GET", headers = {}, body }) {
    const params = {
      url,
      method,
      headers: { ...headers },
      throw: false
    };
    if (body !== undefined && body !== null) {
      if (typeof body === "string") {
        params.body = body;
      } else {
        params.body = toArrayBuffer(body);
      }
    }
    const res = await requestUrl(params);
    const normHeaders = normalizeHeaders(res.headers);
    const arrayBuffer = res.arrayBuffer || new ArrayBuffer(0);
    let cachedText;
    let cachedJson;
    return {
      status: res.status,
      headers: normHeaders,
      arrayBuffer,
      get text() {
        if (cachedText === undefined) {
          try {
            cachedText = typeof res.text === "string"
              ? res.text
              : textDecoder.decode(new Uint8Array(arrayBuffer));
          } catch (_err) {
            cachedText = textDecoder.decode(new Uint8Array(arrayBuffer));
          }
        }
        return cachedText;
      },
      get json() {
        if (cachedJson === undefined) {
          try {
            cachedJson = res.json !== undefined ? res.json : safeParseJson(this.text);
          } catch (_err) {
            cachedJson = safeParseJson(this.text);
          }
        }
        return cachedJson;
      }
    };
  };
}

function formatOAuthError(res, fallback) {
  const data = responseJson(res);
  if (data && (data.error_description || data.error)) {
    return `${fallback}: ${data.error_description || data.error}`;
  }
  return `${fallback} (HTTP ${res.status})`;
}

async function requestDeviceCode({ httpRequest, clientId, scope = DRIVE_SCOPE }) {
  if (!clientId) {
    throw new Error("OAuth clientId is required");
  }
  const res = await httpRequest({
    url: DEVICE_CODE_URL,
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: formEncode({ client_id: clientId, scope })
  });
  if (res.status < 200 || res.status >= 300) {
    throw new Error(formatOAuthError(res, "Device code request failed"));
  }
  const data = responseJson(res);
  if (!data || !data.device_code || !data.user_code) {
    throw new Error("Device code response was missing required fields");
  }
  return {
    device_code: data.device_code,
    user_code: data.user_code,
    verification_url: data.verification_url || data.verification_uri || "https://www.google.com/device",
    expires_in: Number(data.expires_in) || 1800,
    interval: Number(data.interval) || 5
  };
}

async function pollDeviceToken({ httpRequest, clientId, clientSecret, deviceCode }) {
  const params = {
    client_id: clientId,
    device_code: deviceCode,
    grant_type: "urn:ietf:params:oauth:grant-type:device_code"
  };
  if (clientSecret) {
    params.client_secret = clientSecret;
  }
  const res = await httpRequest({
    url: TOKEN_URL,
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: formEncode(params)
  });
  const data = responseJson(res) || {};
  if (res.status >= 200 && res.status < 300 && data.access_token) {
    const expiresIn = Number(data.expires_in) || 3600;
    return {
      status: "ok",
      tokens: {
        accessToken: data.access_token,
        refreshToken: data.refresh_token || "",
        expiresAt: Date.now() + expiresIn * 1000,
        scope: data.scope || "",
        tokenType: data.token_type || "Bearer"
      }
    };
  }
  if (data.error === "authorization_pending") return { status: "pending" };
  if (data.error === "slow_down") return { status: "slow_down" };
  if (data.error === "expired_token") return { status: "expired" };
  if (data.error === "access_denied") return { status: "denied" };
  throw new Error(formatOAuthError(res, "OAuth token polling failed"));
}

async function refreshAccessToken({ httpRequest, clientId, clientSecret, refreshToken }) {
  if (!clientId || !refreshToken) {
    throw new Error("OAuth clientId and refreshToken are required to refresh access token");
  }
  const params = {
    client_id: clientId,
    refresh_token: refreshToken,
    grant_type: "refresh_token"
  };
  if (clientSecret) {
    params.client_secret = clientSecret;
  }
  const res = await httpRequest({
    url: TOKEN_URL,
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: formEncode(params)
  });
  const data = responseJson(res) || {};
  if (res.status < 200 || res.status >= 300 || !data.access_token) {
    const err = new Error(formatOAuthError(res, "OAuth token refresh failed"));
    err.status = res.status;
    err.oauthError = data.error || "";
    throw err;
  }
  const expiresIn = Number(data.expires_in) || 3600;
  return {
    accessToken: data.access_token,
    expiresAt: Date.now() + expiresIn * 1000,
    scope: data.scope || "",
    tokenType: data.token_type || "Bearer"
  };
}

function escapeDriveQueryValue(value) {
  return String(value).replace(/\\/g, "\\\\").replace(/'/g, "\\'");
}

function normalizeFileMeta(item) {
  if (!item) return null;
  const meta = {
    id: item.id,
    name: item.name,
    mimeType: item.mimeType,
    size: item.size !== undefined && item.size !== null ? Number(item.size) : undefined,
    modifiedTime: item.modifiedTime,
    version: item.version !== undefined && item.version !== null ? String(item.version) : undefined
  };
  if (item.trashed !== undefined) {
    meta.trashed = Boolean(item.trashed);
  }
  return meta;
}

function sleep(ms) {
  return new Promise((resolve) => globalThis.setTimeout(resolve, ms));
}

function isTransientStatus(status) {
  return status === 429 || status === 500 || status === 502 || status === 503 || status === 504;
}

function parseApiError(res) {
  const data = responseJson(res);
  if (data && data.error) {
    if (typeof data.error === "string") return data.error;
    if (typeof data.error.message === "string") return data.error.message;
  }
  const text = responseText(res);
  return text ? text.slice(0, 240) : `HTTP ${res.status}`;
}

class DriveClient {
  constructor(options) {
    if (!options || typeof options.httpRequest !== "function" || typeof options.getAccessToken !== "function") {
      throw new Error("DriveClient requires httpRequest and getAccessToken functions");
    }
    this.httpRequest = options.httpRequest;
    this.getAccessToken = options.getAccessToken;
    this.onAuthRefresh = options.onAuthRefresh || options.refreshAccessToken || null;
    this.retryDelaysMs = Array.isArray(options.retryDelaysMs) ? options.retryDelaysMs : [250, 750];
  }

  async _request(req, options = {}) {
    const allowStatuses = options.allowStatuses || [];
    let authRetried = false;
    let transientAttempt = 0;

    while (true) {
      const token = await this.getAccessToken();
      const headers = { ...(req.headers || {}), Authorization: `Bearer ${token}` };
      const res = await this.httpRequest({
        url: req.url,
        method: req.method || "GET",
        headers,
        body: req.body
      });

      if (res.status === 401 && !authRetried && typeof this.onAuthRefresh === "function") {
        authRetried = true;
        await this.onAuthRefresh();
        continue;
      }

      if (isTransientStatus(res.status) && transientAttempt < this.retryDelaysMs.length) {
        const delay = this.retryDelaysMs[transientAttempt++];
        await sleep(delay);
        continue;
      }

      if ((res.status >= 200 && res.status < 300) || allowStatuses.includes(res.status)) {
        return res;
      }

      const err = new Error(`Google Drive API error (${res.status}): ${parseApiError(res)}`);
      err.status = res.status;
      throw err;
    }
  }

  async findFile(name, parentId, mimeType) {
    const clauses = [`name = '${escapeDriveQueryValue(name)}'`, "trashed = false"];
    if (parentId) {
      clauses.push(`'${escapeDriveQueryValue(parentId)}' in parents`);
    }
    if (mimeType) {
      clauses.push(`mimeType = '${escapeDriveQueryValue(mimeType)}'`);
    }
    const q = encodeURIComponent(clauses.join(" and "));
    const fields = encodeURIComponent("files(id,name,mimeType,size,modifiedTime,version),nextPageToken");
    const res = await this._request({
      url: `${DRIVE_API}/files?q=${q}&pageSize=10&fields=${fields}`,
      method: "GET"
    });
    const data = responseJson(res);
    const files = data && Array.isArray(data.files) ? data.files : [];
    return files.length > 0 ? normalizeFileMeta(files[0]) : null;
  }

  async listChildren(parentId) {
    const all = [];
    let pageToken = "";
    const q = encodeURIComponent(`'${escapeDriveQueryValue(parentId)}' in parents and trashed = false`);
    const fields = encodeURIComponent("files(id,name,mimeType,size,modifiedTime,version),nextPageToken");

    do {
      const tokenParam = pageToken ? `&pageToken=${encodeURIComponent(pageToken)}` : "";
      const res = await this._request({
        url: `${DRIVE_API}/files?q=${q}&pageSize=1000&fields=${fields}${tokenParam}`,
        method: "GET"
      });
      const data = responseJson(res) || {};
      const files = Array.isArray(data.files) ? data.files : [];
      for (const item of files) {
        all.push(normalizeFileMeta(item));
      }
      pageToken = data.nextPageToken || "";
    } while (pageToken);

    return all;
  }

  async ensureFolder(name, parentId) {
    const existing = await this.findFile(name, parentId, FOLDER_MIME);
    if (existing) return existing.id;
    const body = { name, mimeType: FOLDER_MIME };
    if (parentId) body.parents = [parentId];
    const res = await this._request({
      url: `${DRIVE_API}/files?fields=id,name,mimeType,modifiedTime,version`,
      method: "POST",
      headers: { "Content-Type": "application/json; charset=UTF-8" },
      body: JSON.stringify(body)
    });
    const data = responseJson(res);
    if (!data || !data.id) {
      throw new Error(`Failed to create Drive folder: ${name}`);
    }
    return data.id;
  }

  async downloadFileBytes(fileId) {
    const res = await this._request({
      url: `${DRIVE_API}/files/${encodeURIComponent(fileId)}?alt=media`,
      method: "GET"
    });
    return new Uint8Array(res.arrayBuffer);
  }

  async uploadFileBytes({ name, parentId, fileId, bytes, mimeType = "application/octet-stream" }) {
    const data = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    const metadata = fileId
      ? { name }
      : parentId
        ? { name, parents: [parentId] }
        : { name };
    const fields = "id,name,size,modifiedTime,version";

    if (data.byteLength <= MULTIPART_THRESHOLD) {
      const boundary = `bds-${randomUuid()}`;
      const partHeader = textEncoder.encode(
        `--${boundary}\r\n` +
          `Content-Type: application/json; charset=UTF-8\r\n\r\n` +
          `${JSON.stringify(metadata)}\r\n` +
          `--${boundary}\r\n` +
          `Content-Type: ${mimeType}\r\n\r\n`
      );
      const partFooter = textEncoder.encode(`\r\n--${boundary}--`);
      const body = concatBytes([partHeader, data, partFooter]);
      const url = fileId
        ? `${DRIVE_UPLOAD_API}/files/${encodeURIComponent(fileId)}?uploadType=multipart&fields=${fields}`
        : `${DRIVE_UPLOAD_API}/files?uploadType=multipart&fields=${fields}`;
      const res = await this._request({
        url,
        method: fileId ? "PATCH" : "POST",
        headers: { "Content-Type": `multipart/related; boundary=${boundary}` },
        body
      });
      const result = responseJson(res);
      if (!result || !result.id) {
        throw new Error(`Multipart upload did not return file metadata for ${name}`);
      }
      return normalizeFileMeta(result);
    }

    const initUrl = fileId
      ? `${DRIVE_UPLOAD_API}/files/${encodeURIComponent(fileId)}?uploadType=resumable&fields=${fields}`
      : `${DRIVE_UPLOAD_API}/files?uploadType=resumable&fields=${fields}`;
    const initRes = await this._request({
      url: initUrl,
      method: fileId ? "PATCH" : "POST",
      headers: {
        "Content-Type": "application/json; charset=UTF-8",
        "X-Upload-Content-Type": mimeType,
        "X-Upload-Content-Length": String(data.byteLength)
      },
      body: JSON.stringify(metadata)
    });
    const sessionUrl = getHeader(initRes.headers, "location");
    if (!sessionUrl) {
      throw new Error(`Resumable upload did not return a Location header for ${name}`);
    }

    let offset = 0;
    while (offset < data.byteLength) {
      const end = Math.min(offset + RESUMABLE_CHUNK_SIZE, data.byteLength);
      const chunk = data.slice(offset, end);
      const chunkRes = await this._request(
        {
          url: sessionUrl,
          method: "PUT",
          headers: {
            "Content-Type": mimeType,
            "Content-Range": `bytes ${offset}-${end - 1}/${data.byteLength}`
          },
          body: chunk
        },
        { allowStatuses: [308] }
      );

      if (chunkRes.status === 308) {
        const rangeHeader = getHeader(chunkRes.headers, "range");
        let nextOffset = end;
        if (rangeHeader) {
          const match = /bytes=\d+-(\d+)/i.exec(rangeHeader);
          if (match) {
            nextOffset = Number(match[1]) + 1;
          }
        }
        if (nextOffset <= offset) {
          throw new Error(`Resumable upload stalled at byte ${offset} for ${name}`);
        }
        offset = nextOffset;
        continue;
      }

      const result = responseJson(chunkRes);
      if (!result || !result.id) {
        throw new Error(`Resumable upload did not return file metadata for ${name}`);
      }
      return normalizeFileMeta(result);
    }

    throw new Error(`Resumable upload completed without final response for ${name}`);
  }

  async trashFile(fileId) {
    const res = await this._request({
      url: `${DRIVE_API}/files/${encodeURIComponent(fileId)}?fields=id,name,trashed`,
      method: "PATCH",
      headers: { "Content-Type": "application/json; charset=UTF-8" },
      body: JSON.stringify({ trashed: true })
    });
    return normalizeFileMeta(responseJson(res));
  }

  async getFileMetadata(fileId) {
    const res = await this._request({
      url: `${DRIVE_API}/files/${encodeURIComponent(fileId)}?fields=id,name,size,modifiedTime,version,trashed`,
      method: "GET"
    });
    return normalizeFileMeta(responseJson(res));
  }
}

module.exports = {
  DEVICE_CODE_URL,
  TOKEN_URL,
  DRIVE_SCOPE,
  DRIVE_API,
  DRIVE_UPLOAD_API,
  FOLDER_MIME,
  MULTIPART_THRESHOLD,
  RESUMABLE_CHUNK_SIZE,
  getHeader,
  normalizeHeaders,
  createFetchAdapter,
  createObsidianRequestAdapter,
  requestDeviceCode,
  pollDeviceToken,
  refreshAccessToken,
  escapeDriveQueryValue,
  DriveClient
};
