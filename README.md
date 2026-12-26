# nxc
<p align="center">
    <a href="https://ko-fi.com/I2I35XISJ" target="_blank"><img alt='Kofi' src="https://img.shields.io/static/v1?label=Support%20Us&message=KO.FI&color=ff5e5b&logo=kofi&logoColor=white&style=for-the-badge&scale=1.4">
    </a> <br>
</p>

NightX Client File Uploader is a simple host for file uploader, paste bin and URL shortener, with oauth and dashboard.

# Features
* Drop files, paste text or a link into one box, with upload progress
* Links expire after 3 hours unless you pick something else
* One-time links that are deleted after they are opened
* Password protected links
* Viewer with syntax highlighting, images, video, audio and PDF
* Log in with GitHub to keep a history, delete uploads and make links that never expire
* Discord webhook for new uploads

# Usage
```sh
./start
```

You would need to fill .env.example then rename it to .env for the backend server to work, and `nginx.conf` is provided for reverse proxy. `VITE_NXC_BACKEND` can stay empty unless the frontend is served from somewhere else than the backend.

## Routes

### Authentication

* **GET** `/auth/github/login` — Initiates GitHub OAuth2 flow.
* **GET** `/auth/github/callback` — Handles the redirection from GitHub and exchanges the code for a token.
* **GET** `/auth/me` — Returns the currently authenticated user's profile.
* **POST** `/auth/logout` — Invalidates the session and clears the cookie.

### URL Shortener

* **POST** `/` — Creates a new short link (by providing the `url` field).
* **GET** `/s/:slug` — Redirects the browser to the original long URL.

### Pastebin

* **POST** `/` — Submits a new paste (by providing the `content` field).
* **GET** `/i/:slug` — Displays the highlighted paste in the web viewer.
* **GET** `/i/raw/:slug` — Returns the raw text content of the paste.

### Files & Images

* **POST** `/` — Uploads a single file/image via Multipart (by providing the `file` field).
* **GET** `/i/:slug` — Displays the file/image/code in the web viewer.
* **GET** `/i/raw/:slug` — Serves the raw file with the original mime-type.
* **GET** `/i/bin/:slug` — Direct file/image download as attachment.

### Upload fields

These work on every `POST /`.

* `expires_at` — When the link stops working. `30m`, `3h`, `7d`, or a UTC time like `2026-02-15T12:00`. Defaults to `3h`. `never` and anything over 30 days need an account.
* `password` — Ask for this password before opening the link. Scripts can add `?password=` to the URL instead.
* `one_time` — Set to `true` to delete it after it is opened once. Opening asks for confirmation first, so link previews in chat apps don't use it up. Scripts can `POST` to `/i/raw/:slug` instead.
* `title` — Name of the file or paste. Defaults to the file name, or the first line of the paste.
* `syntax` — Language to highlight a paste as.

Expired files and links stop working straight away and are deleted within 10 minutes. Uploads can be up to 100 MB.

### Management

* **GET** `/api/urls` — Lists all short URLs owned by the current user.
* **GET** `/api/files` — Lists all uploaded files and pastes owned by the current user.
* **POST** `/api/:kind/delete` — Deletes a record by type (where `:kind` is `url` or `file`).
* **POST** `/api/webhooks` — Registers a Discord webhook for upload notifications.

# Building
You will need to run these with elevated privilages.
```sh
# For backend
cd backend
cargo install nxs

# For cli
cd cli
cargo install nxc

# For frontend
cd frontend
npm i
npm run build
```

# Contributions
Contributions are welcomed, feel free to open a pull request.

# License
This project is licensed under the GNU Public License v3.0. See [LICENSE](https://github.com/night0721/nxc/blob/master/LICENSE) for more information.
