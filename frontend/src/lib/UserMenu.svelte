<script lang="ts">
	import { addWebhook, loginUrl, logout } from './api';
	import { userState } from './User.svelte';

	let open = $state(false);
	let webhook = $state('');
	let message = $state('');
	let failed = $state(false);
	let root: HTMLElement | undefined = $state();

	async function attempt(work: () => Promise<unknown>, done: () => void) {
		message = '';
		failed = false;
		try {
			await work();
			done();
		} catch (e) {
			failed = true;
			message = (e as Error).message;
		}
	}

	function saveWebhook(e: SubmitEvent) {
		e.preventDefault();
		attempt(
			() => addWebhook(webhook.trim()),
			() => {
				webhook = '';
				message = 'Saved. New uploads are posted there.';
			}
		);
	}
</script>

<svelte:window
	onclick={(e) => open && !root?.contains(e.target as Node) && (open = false)}
	onkeydown={(e) => e.key === 'Escape' && (open = false)}
/>

{#if userState.user}
	<div class="root" bind:this={root}>
		<button class="who" aria-expanded={open} onclick={() => (open = !open)}>
			{#if userState.user.avatar_url}<img src={userState.user.avatar_url} alt="" />{/if}
			{userState.user.username}
		</button>
		{#if open}
			<div class="popup">
				<form onsubmit={saveWebhook}>
					<label for="webhook">Post new uploads to Discord</label>
					<div>
						<input id="webhook" bind:value={webhook} type="url" placeholder="Webhook URL" pattern="https://discord\.com/api/webhooks/.+" title="Starts with https://discord.com/api/webhooks/" required />
						<button class="btn">Save</button>
					</div>
					{#if message}<p class={{ error: failed }} role="status">{message}</p>{/if}
				</form>
				<button onclick={() => attempt(logout, () => location.reload())}>Log out</button>
			</div>
		{/if}
	</div>
{:else if userState.ready}
	<a class="btn" href={loginUrl}>Log in with GitHub</a>
{/if}

<style>
	.root {
		position: relative;
	}

	.who {
		display: flex;
		align-items: center;
		gap: 0.6rem;
		height: 2.5rem;
		padding: 0 0.75rem;
		border: 0;
		border-radius: 6px;
		background: none;
		cursor: pointer;
	}

	.who:hover,
	.who[aria-expanded='true'] {
		background: var(--surface0);
	}

	img {
		width: 1.6rem;
		height: 1.6rem;
		border-radius: 50%;
	}

	.popup {
		width: min(22rem, calc(100vw - 2.5rem));
	}

	form {
		padding: 0.6rem 0.7rem 0.9rem;
	}

	form > div {
		display: flex;
		gap: 0.5rem;
		margin-top: 0.4rem;
	}

	form input {
		flex: 1;
	}

	p {
		margin-top: 0.5rem;
		color: var(--green);
	}

	p.error {
		color: var(--red);
	}
</style>
