<script lang="ts">
	import { deleteItem, getItems, linkOf, loginUrl, origin, parseTime, upload } from '$lib/api';
	import Composer, { type Draft } from '$lib/Composer.svelte';
	import { copyText } from '$lib/format';
	import Row, { type Entry } from '$lib/Row.svelte';
	import { userState } from '$lib/User.svelte';

	let entries: Entry[] = $state([]);
	let search = $state('');
	let openMenu = $state('');
	let status = $state('');
	let loadError = $state('');
	let loaded = $state(false);
	let now = $state(Date.now());
	let count = 0;

	let live = $derived(entries.filter((e) => e.state !== 'done' || e.item.expires === null || e.item.expires > now));
	let shown = $derived.by(() => {
		const q = search.trim().toLowerCase();
		return q ? live.filter((e) => `${e.item.name} ${e.item.slug}`.toLowerCase().includes(q)) : live;
	});

	$effect(() => {
		const timer = setInterval(() => (now = Date.now()), 10000);
		return () => clearInterval(timer);
	});

	$effect(() => {
		if (userState.user) load();
	});

	async function load() {
		loadError = '';
		try {
			const items = await getItems();
			// Keep anything uploaded while this was loading
			const known = new Set(items.map((i) => i.slug));
			entries = [
				...entries.filter((e) => !known.has(e.item.slug)),
				...items.map((item) => ({ key: item.slug, item, state: 'done' as const, progress: 1, error: '', copied: false }))
			];
			loaded = true;
		} catch (e) {
			loadError = (e as Error).message;
		}
	}

	async function start(drafts: Draft[]) {
		const added = drafts.map(({ form, item }) => {
			const entry: Entry = $state({
				key: `new${count++}`,
				item: { ...item, slug: '', created: Date.now(), expires: null, oneTime: false },
				state: 'uploading',
				progress: 0,
				error: '',
				copied: false
			});
			entry.retry = async () => {
				if (await send(entry, form)) copy([entry]);
			};
			return { entry, form };
		});
		entries.unshift(...added.map((a) => a.entry));

		const ok = await Promise.all(added.map((a) => send(a.entry, a.form)));
		const done = added.filter((_, i) => ok[i]).map((a) => a.entry);
		if (done.length) copy(done);
	}

	async function send(entry: Entry, form: FormData): Promise<boolean> {
		entry.state = 'uploading';
		entry.progress = 0;
		const { result, cancel } = upload(form, (done) => (entry.progress = done));
		entry.cancel = () => {
			cancel();
			remove(entry);
		};
		try {
			const res = await result;
			now = Date.now();
			Object.assign(entry.item, {
				slug: res.id,
				name: res.title ?? entry.item.name,
				created: now,
				expires: parseTime(res.expires_at),
				oneTime: res.one_time
			});
			entry.state = 'done';
			return true;
		} catch (e) {
			entry.error = (e as Error).message;
			entry.state = 'failed';
			return false;
		}
	}

	async function copy(which: Entry[]) {
		if (!(await copyText(which.map((e) => linkOf(e.item)).join('\n')))) {
			status = "Couldn't copy the link";
			return;
		}
		status = which.length > 1 ? `${which.length} links copied` : 'Link copied';
		for (const e of entries) e.copied = which.includes(e);
		setTimeout(() => {
			for (const e of which) e.copied = false;
			status = '';
		}, 2000);
	}

	function remove(entry: Entry) {
		entries = entries.filter((e) => e.key !== entry.key);
	}

	async function del(entry: Entry) {
		try {
			await deleteItem(entry.item);
			remove(entry);
		} catch (e) {
			entry.error = `Not deleted: ${(e as Error).message}`;
		}
	}
</script>

<svelte:window
	onclick={() => (openMenu = '')}
	onkeydown={(e) => e.key === 'Escape' && (openMenu = '')}
/>

<h1 class="sr-only">Upload files, save text or shorten a link</h1>
<Composer onsubmit={start} />
<p class="sr-only" role="status">{status}</p>

<section aria-label="Uploads">
	{#if userState.user && live.length > 5}
		<input type="search" bind:value={search} aria-label="Search your uploads" placeholder="Search {live.length} uploads" />
	{/if}

	{#if loadError}
		<p class="note"><span class="error">Your uploads didn't load. {loadError}</span> <button class="btn" onclick={load}>Retry</button></p>
	{/if}

	<ul>
		{#each shown as entry (entry.key)}
			<Row
				{entry}
				{now}
				mine={!!userState.user}
				open={openMenu === entry.key}
				ontoggle={() => {
					const key = openMenu === entry.key ? '' : entry.key;
					// After the click has reached the window and closed the open menu
					setTimeout(() => (openMenu = key));
				}}
				oncopy={() => copy([entry])}
				ondelete={() => del(entry)}
				ondismiss={() => remove(entry)}
			/>
		{/each}
	</ul>

	{#if userState.user}
		{#if loaded && !live.length}
			<p class="note">Nothing here yet. What you upload is listed here until it expires.</p>
		{:else if search && !shown.length}
			<p class="note">Nothing matches "{search}".</p>
		{/if}
	{:else if userState.ready}
		<p class="note">
			{live.length ? 'This list is gone when you leave the page.' : ''}
			<a href={loginUrl}>Log in</a> to keep a history, delete uploads and make links that never expire.
		</p>
	{/if}
</section>

<footer>
	<details>
		<summary>Use it from a terminal</summary>
		<pre>curl -F file=@photo.png {origin()}/
curl -F content="some text" -F syntax=rust {origin()}/
curl -F url=https://example.com {origin()}/</pre>
		<p>Add any of these to a request:</p>
		<pre>-F expires_at=7d      <i>30m, 3h, 7d or a UTC time like 2026-02-15T12:00, 3h if left out</i>
-F password=secret    <i>ask for a password</i>
-F one_time=true      <i>delete it after it is opened once</i>
-F title=name         <i>name to show instead of the file name</i></pre>
	</details>
	<a href="https://github.com/night0721/nxc">Source</a>
</footer>

<style>
	section {
		margin-top: 2rem;
	}

	section > input {
		width: 100%;
		margin-bottom: 0.5rem;
	}

	ul {
		margin: 0;
		padding: 0;
	}

	.note {
		margin-top: 1.25rem;
		color: var(--subtext);
	}

	.note .btn {
		margin-left: 0.5rem;
	}

	footer {
		position: relative;
		margin-top: 3.5rem;
		color: var(--subtext);
	}

	footer > a {
		position: absolute;
		top: 0;
		right: 0;
		color: inherit;
	}

	summary {
		width: fit-content;
		cursor: pointer;
	}

	details p {
		margin-top: 1rem;
	}

	pre {
		margin: 0.75rem 0 0;
		padding: 1rem 1.25rem;
		border-radius: 6px;
		background: var(--crust);
		color: var(--text);
		font: 400 0.95rem/1.7 var(--mono);
		overflow-x: auto;
	}

	pre i {
		color: var(--subtext);
		font-style: normal;
	}
</style>
