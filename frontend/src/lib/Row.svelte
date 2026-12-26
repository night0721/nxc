<script lang="ts" module>
	import type { Item } from './api';

	export type Entry = {
		key: string;
		item: Item;
		state: 'uploading' | 'failed' | 'done';
		progress: number;
		error: string;
		copied: boolean;
		cancel?: () => void;
		retry?: () => void;
	};
</script>

<script lang="ts">
	import { fileUrl, linkOf, pathOf } from './api';
	import { formatSize, timeLeft } from './format';

	type Props = {
		entry: Entry;
		now: number;
		mine: boolean;
		open: boolean;
		ontoggle: () => void;
		oncopy: () => void;
		ondelete: () => void;
		ondismiss: () => void;
	};
	let { entry, now, mine, open, ontoggle, oncopy, ondelete, ondismiss }: Props = $props();

	let item = $derived(entry.item);
	let confirming = $state(false);

	// Fills up while uploading, then drains until the link expires
	let bar = $derived.by(() => {
		if (entry.state === 'uploading') return entry.progress;
		if (entry.state === 'failed' || item.expires === null) return 0;
		return Math.max(0, Math.min(1, (item.expires - now) / (item.expires - item.created)));
	});
	let low = $derived(entry.state === 'done' && item.expires !== null && bar < 0.25);
</script>

<li>
	{#if confirming}
		<div class="info">
			<span class="name">Delete {item.name}?</span>
			<span class="facts">The link stops working right away.</span>
		</div>
		<button class="btn danger" onclick={() => { confirming = false; ondelete(); }}>Delete</button>
		<button class="btn" onclick={() => (confirming = false)}>Keep</button>
	{:else if entry.state === 'done'}
		<button class="info copy" onclick={oncopy}>
			<span class="line">
				<span class="name">{item.name}</span>
				<span class={['action', { copied: entry.copied }]}>{entry.copied ? 'Copied' : 'Copy link'}</span>
			</span>
			<span class="facts">
				<span>{pathOf(item)}</span>
				{#if item.size !== null}<span>{formatSize(item.size)}</span>{/if}
				<span class={{ low }}>{timeLeft(item.expires, now)}</span>
				{#if item.oneTime}<span>one-time</span>{/if}
				{#if item.locked}<span>password</span>{/if}
				{#if entry.error}<span class="error" role="alert">{entry.error}</span>{/if}
			</span>
		</button>
		<div class="more">
			<button class="dots" aria-label="More for {item.name}" aria-expanded={open} onclick={ontoggle}>&hellip;</button>
			{#if open}
				<div class="popup">
					<a href={linkOf(item)} target="_blank" rel="noopener">{item.kind === 'url' ? 'Open' : 'View'}</a>
					{#if item.kind === 'file' && !item.oneTime}
						<a href={fileUrl(item, 'raw')} target="_blank" rel="noopener">Raw</a>
						<a href={fileUrl(item, 'bin')}>Download</a>
					{/if}
					{#if mine}<button class="error" onclick={() => (confirming = true)}>Delete</button>{/if}
				</div>
			{/if}
		</div>
	{:else}
		<div class="info">
			<span class="name">{item.name}</span>
			{#if entry.state === 'failed'}
				<span class="facts error" role="alert">{entry.error}</span>
			{:else}
				<span class="facts">
					{entry.progress < 1 ? `Uploading, ${Math.floor(entry.progress * 100)}%` : 'Saving'}
				</span>
			{/if}
		</div>
		{#if entry.state === 'failed'}
			<button class="btn" onclick={entry.retry}>Retry</button>
			<button class="btn" onclick={ondismiss}>Dismiss</button>
		{:else}
			<button class="btn" onclick={entry.cancel}>Cancel</button>
		{/if}
	{/if}
	<span class={['bar', { low }]} style:transform="scaleX({bar})"></span>
</li>

<style>
	li {
		position: relative;
		display: flex;
		align-items: center;
		gap: 0.5rem;
		min-height: 4.25rem;
		box-shadow: inset 0 -2px var(--surface0);
	}

	.bar {
		position: absolute;
		inset: auto 0 0;
		height: 2px;
		background: var(--lavender);
		transform-origin: left;
		transition: transform 0.3s linear;
		pointer-events: none;
	}

	.bar.low {
		background: var(--peach);
	}

	.info {
		flex: 1;
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 0.1rem;
		min-width: 0;
		padding: 0.65rem 0;
	}

	.copy {
		border: 0;
		background: none;
		text-align: left;
		cursor: pointer;
	}

	.line {
		display: flex;
		align-items: baseline;
		gap: 1rem;
	}

	.name {
		flex: 1;
		min-width: 0;
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
		font-weight: 600;
	}

	.action {
		color: var(--lavender);
	}

	.action.copied {
		color: var(--green);
	}

	.copy:hover .action {
		text-decoration: underline;
		text-underline-offset: 0.2em;
	}

	.facts {
		display: flex;
		flex-wrap: wrap;
		gap: 0 1.1rem;
		color: var(--subtext);
	}

	.facts.error,
	.facts .error {
		color: var(--red);
	}

	.facts .low {
		color: var(--peach);
	}

	.more {
		position: relative;
	}

	.dots {
		width: 2.5rem;
		height: 2.5rem;
		border: 0;
		border-radius: 6px;
		background: none;
		font-size: 1.25rem;
		line-height: 1;
		cursor: pointer;
	}

	.dots:hover,
	.dots[aria-expanded='true'] {
		background: var(--surface0);
	}

	.popup .error {
		color: var(--red);
	}

	.danger {
		border-color: var(--red);
		background: var(--red);
		color: var(--crust);
		font-weight: 650;
	}

	.danger:hover {
		background: var(--peach);
		border-color: var(--peach);
	}

	@media (prefers-reduced-motion: reduce) {
		.bar {
			transition: none;
		}
	}
</style>
