export function formatSize(bytes: number): string {
	if (bytes < 1024) return `${bytes} B`;
	if (bytes < 1024 * 1024) return `${Math.round(bytes / 1024)} KB`;
	return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
}

export function timeLeft(expires: number | null, now: number): string {
	if (expires === null) return 'never expires';
	const mins = Math.ceil((expires - now) / 60000);
	if (mins <= 1) return 'expires in under a minute';
	const hours = Math.floor(mins / 60);
	if (hours >= 48) return `expires in ${Math.round(hours / 24)} days`;
	if (hours === 0) return `expires in ${mins}m`;
	return `expires in ${hours}h${mins % 60 ? ` ${mins % 60}m` : ''}`;
}

// The link if `text` is nothing but one, with https:// added when it has no scheme
export function asLink(text: string): string | null {
	const t = text.trim();
	if (/^https?:\/\/\S+$/i.test(t)) return URL.canParse(t) ? t : null;
	if (/^[\w-]+(\.[\w-]+)+(:\d+)?([/?#]\S*)?$/.test(t)) return `https://${t}`;
	return null;
}

export const hasScheme = (text: string) => /^\s*https?:\/\//i.test(text);

// False when the browser refuses, which it does if too long passed since a click
export async function copyText(text: string): Promise<boolean> {
	try {
		await navigator.clipboard.writeText(text);
		return true;
	} catch {
		// navigator.clipboard is missing without https
		const el = document.createElement('textarea');
		el.value = text;
		el.style.position = 'fixed';
		document.body.append(el);
		el.select();
		const ok = document.execCommand('copy');
		el.remove();
		return ok;
	}
}
