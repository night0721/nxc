<script lang="ts">
	import { onMount } from 'svelte';
	import '../app.css';
	import { getUser } from '$lib/api';
	import UserMenu from '$lib/UserMenu.svelte';
	import { userState } from '$lib/User.svelte';

	let { children } = $props();

	onMount(async () => {
		userState.user = await getUser();
		userState.ready = true;
	});
</script>

<div class="page">
	<header class="top">
		<a class="mark" href="/">nxc</a>
		<UserMenu />
	</header>
	<main>
		{@render children()}
	</main>
</div>
