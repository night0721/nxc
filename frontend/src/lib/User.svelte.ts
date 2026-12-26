export type User = {
	username: string;
	avatar_url: string | null;
};

// `ready` is false until we know if someone is logged in
export const userState = $state({
	user: null as User | null,
	ready: false
});
