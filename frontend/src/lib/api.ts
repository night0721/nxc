import type { User } from './User.svelte';

// Empty means the backend that serves this page
const BASE: string = import.meta.env.VITE_NXC_BACKEND ?? '';

export const MAX_SIZE = 100 * 1024 * 1024;
export const loginUrl = `${BASE}/auth/github/login`;

export type Item = {
	kind: 'file' | 'url';
	slug: string;
	name: string;
	size: number | null;
	created: number;
	expires: number | null;
	oneTime: boolean;
	locked: boolean;
};

export type UploadResult = {
	id: string;
	title?: string;
	expires_at: string | null;
	one_time: boolean;
};

export const origin = () => BASE || location.origin;
export const pathOf = (item: Item) => `/${item.kind === 'url' ? 's' : 'i'}/${item.slug}`;
export const linkOf = (item: Item) => origin() + pathOf(item);
export const fileUrl = (item: Item, mode: 'raw' | 'bin') => `${origin()}/i/${mode}/${item.slug}`;
export const shortTarget = (url: string) => url.replace(/^https?:\/\/(www\.)?/, '').replace(/\/$/, '');

// The backend sends UTC, some of it without saying so
export function parseTime(time: string | null): number | null {
	return time ? Date.parse(time.slice(0, 23).replace(/Z$/, '') + 'Z') : null;
}

async function request(path: string, init: RequestInit = {}): Promise<Response> {
	let res: Response;
	try {
		res = await fetch(BASE + path, { credentials: 'include', ...init });
	} catch {
		throw new Error("Can't reach the server. Check your connection.");
	}
	if (!res.ok) throw new Error(errorText(res.status, res.headers.get('content-type'), await res.text()));
	return res;
}

// Errors from the backend are plain text, a proxy in front of it may send a page
function errorText(status: number, type: string | null, body: string): string {
	return type?.startsWith('text/plain') && body ? body : `The server answered with error ${status}`;
}

const post = (path: string, body?: object) =>
	request(path, {
		method: 'POST',
		headers: { 'content-type': 'application/json' },
		body: JSON.stringify(body ?? {})
	});

export async function getUser(): Promise<User | null> {
	const res = await fetch(`${BASE}/auth/me`, { credentials: 'include' }).catch(() => null);
	return res?.ok ? res.json() : null;
}

export async function getItems(): Promise<Item[]> {
	const [files, urls] = await Promise.all(
		['/api/files', '/api/urls'].map(async (path) => (await request(path)).json())
	);
	const common = (rec: any) => ({
		slug: rec.slug,
		created: parseTime(rec.created_at)!,
		oneTime: rec.one_time,
		locked: rec.protected
	});
	const items: Item[] = [
		...files.map((f: any) => ({
			...common(f),
			kind: 'file',
			name: f.title || f.slug,
			size: f.size_bytes,
			expires: parseTime(f.delete_at)
		})),
		...urls.map((u: any) => ({
			...common(u),
			kind: 'url',
			name: shortTarget(u.target_url),
			size: null,
			expires: parseTime(u.expires_at)
		}))
	];
	return items.sort((a, b) => b.created - a.created);
}

export const deleteItem = (item: Item) => post(`/api/${item.kind}/delete`, { id: item.slug });
export const addWebhook = (target_url: string) => post('/api/webhooks', { target_url });
export const logout = () => post('/auth/logout');

// fetch can't report upload progress
export function upload(form: FormData, onprogress: (done: number) => void) {
	const xhr = new XMLHttpRequest();
	const result = new Promise<UploadResult>((resolve, reject) => {
		xhr.upload.onprogress = (e) => e.lengthComputable && onprogress(e.loaded / e.total);
		xhr.onload = () =>
			xhr.status === 201
				? resolve(JSON.parse(xhr.responseText))
				: reject(new Error(errorText(xhr.status, xhr.getResponseHeader('content-type'), xhr.responseText)));
		xhr.onerror = () => reject(new Error('The upload was interrupted. Check your connection.'));
		xhr.onabort = () => reject(new Error('Cancelled'));
	});
	xhr.open('POST', `${BASE}/`);
	xhr.withCredentials = true;
	xhr.send(form);
	return { result, cancel: () => xhr.abort() };
}
