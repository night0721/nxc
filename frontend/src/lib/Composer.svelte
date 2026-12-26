<script lang="ts">
	import { MAX_SIZE, shortTarget, type Item } from './api';
	import { asLink, formatSize, hasScheme } from './format';
	import { userState } from './User.svelte';

	export type Draft = { form: FormData; item: Pick<Item, 'kind' | 'name' | 'size' | 'locked'> };

	let { onsubmit }: { onsubmit: (drafts: Draft[]) => void } = $props();

	const EXPIRY = [
		['3h', '3 hours'],
		['1d', '1 day'],
		['7d', '7 days'],
		['30d', '30 days']
	];
	const LANGUAGES = 'bash c cpp css diff go html java javascript json lua markdown python rust sql toml typescript xml yaml'.split(' ');

	let files: File[] = $state([]);
	let text = $state('');
	let title = $state('');
	let syntax = $state('');
	let expires = $state('3h');
	let password = $state('');
	let oneTime = $state(false);
	let notice = $state('');
	let dragging = $state(false);
	let picker: HTMLInputElement;

	let link = $derived(asLink(text));
	// What the user picked, for when the guess is wrong
	let choice: 'url' | 'paste' | null = $state(null);
	let kind = $derived(
		files.length ? 'file' : link && (choice ?? (hasScheme(text) ? 'url' : 'paste')) === 'url' ? 'url' : 'paste'
	);
	let ready = $derived(files.length > 0 || text.trim() !== '');
	let action = $derived(
		kind === 'url' ? 'Shorten link'
		: kind === 'paste' && ready ? 'Save paste'
		: files.length > 1 ? `Upload ${files.length} files`
		: 'Upload'
	);

	function addFiles(added: Iterable<File>) {
		const all = [...added];
		const tooBig = all.filter((f) => f.size > MAX_SIZE).map((f) => f.name);
		files.push(...all.filter((f) => f.size <= MAX_SIZE));
		notice = tooBig.length ? `Files can be up to 100 MB. Not added: ${tooBig.join(', ')}` : '';
	}

	function drop(e: DragEvent) {
		dragging = false;
		if (!e.dataTransfer?.types.includes('Files')) return;
		e.preventDefault();
		const items = [...e.dataTransfer.items].filter((i) => i.kind === 'file');
		const folder = items.some((i) => i.webkitGetAsEntry()?.isDirectory);
		addFiles(items.filter((i) => !i.webkitGetAsEntry()?.isDirectory).map((i) => i.getAsFile()!));
		if (folder) notice = "Folders can't be uploaded. Zip it first.";
	}

	function dragover(e: DragEvent) {
		if (!e.dataTransfer?.types.includes('Files')) return;
		e.preventDefault();
		dragging = true;
	}

	function paste(e: ClipboardEvent) {
		if (!e.clipboardData?.files.length) return;
		e.preventDefault();
		addFiles(e.clipboardData.files);
	}

	function submit(e: SubmitEvent) {
		e.preventDefault();
		if (!ready) return;

		const draft = (fields: Record<string, string | Blob>, name: string, size: number | null): Draft => {
			const form = new FormData();
			// The server reads fields in order, so put the file last
			form.set('expires_at', expires);
			if (password) form.set('password', password);
			if (oneTime) form.set('one_time', 'true');
			for (const [key, value] of Object.entries(fields)) form.set(key, value);
			return { form, item: { kind: kind === 'url' ? 'url' : 'file', name, size, locked: !!password } };
		};

		if (kind === 'file') {
			onsubmit(files.map((file) => draft({ file }, file.name, file.size)));
			files = [];
		} else if (kind === 'url') {
			onsubmit([draft({ url: link! }, shortTarget(link!), null)]);
			text = '';
		} else {
			// As a string, the browser would change its line endings to CRLF
			const content = new Blob([text]);
			onsubmit([draft({ title, syntax, content }, title || 'Paste', content.size)]);
			text = title = syntax = '';
		}
		// These are easy to forget about, so they only count for one upload
		password = '';
		oneTime = false;
		choice = null;
		notice = '';
	}
</script>

<svelte:window
	ondrop={drop}
	ondragover={dragover}
	ondragleave={(e) => !e.relatedTarget && (dragging = false)}
	onpaste={paste}
/>

<form onsubmit={submit}>
	<div class={['box', { dragging }]}>
		{#if files.length}
			<ul>
				{#each files as file, i}
					<li>
						<span class="name">{file.name}</span>
						<span class="size">{formatSize(file.size)}</span>
						<button type="button" class="remove" aria-label="Remove {file.name}" onclick={() => files.splice(i, 1)}>&times;</button>
					</li>
				{/each}
			</ul>
		{:else}
			<!-- svelte-ignore a11y_autofocus -->
			<textarea
				bind:value={text}
				class={{ code: kind === 'paste' && ready }}
				aria-label="Text or link"
				placeholder="Drop files here, or type or paste text or a link"
				autofocus
				spellcheck="false"
				onkeydown={(e) => e.key === 'Enter' && (e.ctrlKey || e.metaKey) && e.currentTarget.form?.requestSubmit()}
			></textarea>
		{/if}
		<div class="under">
			{#if files.length || !text}
				<button type="button" class="btn" onclick={() => picker.click()}>{files.length ? 'Add more files' : 'Choose files'}</button>
			{:else if kind === 'paste' && !link}
				<input bind:value={title} aria-label="Title" placeholder="Title (optional)" />
				<input bind:value={syntax} aria-label="Language" placeholder="Language (optional)" list="languages" />
				<datalist id="languages">
					{#each LANGUAGES as language}<option value={language}></option>{/each}
				</datalist>
			{:else if link}
				<div class="choice" role="group" aria-label="What to do with this link">
					<button type="button" aria-pressed={kind === 'url'} onclick={() => (choice = 'url')}>Shorten it</button>
					<button type="button" aria-pressed={kind === 'paste'} onclick={() => (choice = 'paste')}>Save as text</button>
				</div>
			{/if}
		</div>
		{#if dragging}<div class="overlay">Drop to add</div>{/if}
	</div>
	<input bind:this={picker} type="file" multiple hidden onchange={() => { addFiles(picker.files ?? []); picker.value = ''; }} />

	{#if notice}<p class="error" role="alert">{notice}</p>{/if}

	<div class="options">
		<label>
			<span>Expires in</span>
			<select bind:value={expires}>
				{#each EXPIRY as [value, name]}<option {value}>{name}</option>{/each}
				<option value="never" disabled={!userState.user}>{userState.user ? 'Never' : 'Never (log in first)'}</option>
			</select>
		</label>
		<label class="grow">
			<span>Password</span>
			<input type="password" bind:value={password} placeholder="None" autocomplete="new-password" />
		</label>
		<label class="check" title="Deleted after it is opened once">
			<input type="checkbox" bind:checked={oneTime} />
			<span>One-time</span>
		</label>
		<button class="btn primary" disabled={!ready}>{action}</button>
	</div>
</form>

<style>
	.box {
		position: relative;
		border: 1px solid var(--surface1);
		border-radius: 10px;
		background: var(--crust);
	}

	.box:focus-within {
		border-color: var(--lavender);
	}

	textarea {
		display: block;
		width: 100%;
		min-height: 9rem;
		max-height: 55vh;
		padding: 1.1rem 1.25rem;
		border: 0;
		border-radius: 10px;
		outline: none;
		background: none;
		font-size: 1.125rem;
		resize: vertical;
		field-sizing: content;
	}

	textarea.code {
		font: 400 0.95rem/1.6 var(--mono);
	}

	.under {
		display: flex;
		flex-wrap: wrap;
		gap: 0.5rem;
		padding: 0 0.75rem 0.75rem;
	}

	.under > input {
		flex: 1 1 10rem;
	}

	.overlay {
		position: absolute;
		inset: -1px;
		display: grid;
		place-items: center;
		border: 2px dashed var(--lavender);
		border-radius: 10px;
		background: var(--surface0);
		font-size: 1.25rem;
		font-weight: 650;
	}

	ul {
		margin: 0;
		padding: 0.75rem 0.75rem 0.75rem 1.25rem;
		max-height: 50vh;
		overflow-y: auto;
		list-style: none;
	}

	li {
		display: flex;
		align-items: center;
		gap: 1rem;
	}

	.name {
		flex: 1;
		min-width: 0;
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
	}

	.size {
		color: var(--subtext);
	}

	.remove {
		width: 2.25rem;
		height: 2.25rem;
		border: 0;
		border-radius: 6px;
		background: none;
		font-size: 1.25rem;
		line-height: 1;
		cursor: pointer;
	}

	.remove:hover {
		background: var(--surface0);
	}

	.choice {
		display: flex;
		padding: 3px;
		border-radius: 8px;
		background: var(--surface0);
	}

	.choice button {
		height: 2.1rem;
		padding: 0 0.9rem;
		border: 0;
		border-radius: 6px;
		background: none;
		cursor: pointer;
	}

	.choice button[aria-pressed='true'] {
		background: var(--crust);
		font-weight: 650;
	}

	.error {
		margin-top: 0.75rem;
	}

	.options {
		display: flex;
		flex-wrap: wrap;
		align-items: end;
		gap: 0.75rem;
		margin-top: 0.75rem;
	}

	label:not(.check) {
		display: grid;
		gap: 0.2rem;
	}

	label > span {
		color: var(--subtext);
	}

	.grow {
		flex: 1 1 8rem;
	}

	.check {
		display: flex;
		align-items: center;
		gap: 0.5rem;
		height: 2.5rem;
		cursor: pointer;
	}

	.check > span {
		color: var(--text);
	}

	.options > .btn {
		min-width: 9rem;
	}

	@media (max-width: 34rem) {
		.options > .btn {
			flex: 1 0 100%;
			height: 3rem;
		}
	}
</style>
