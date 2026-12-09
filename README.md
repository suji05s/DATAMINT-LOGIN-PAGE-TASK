# Keystone Auth

Keystone Auth is a full-stack authentication demo with a React sign-in experience and an Express API. It supports email/password and Google sign-in, short-lived JWT access tokens, protected resources, and an interactive API/JWT explorer.

## Features

- Register and sign in with email and password
- Sign in with Google using Firebase Authentication
- Hash passwords with bcrypt
- Issue HS256 JWT access tokens with a 15-minute lifetime
- Rotate and revoke tokens on refresh and logout
- Protect API endpoints with Bearer token verification
- Store users, resources, revoked tokens, and authentication events in SQLite
- Explore protected API requests and JWT claims in the workspace

## Tech stack

- React 19, TypeScript, Vite, and Tailwind CSS
- Express 4
- SQLite (`node:sqlite`)
- Firebase Authentication for Google sign-in
- `jsonwebtoken` and `bcryptjs`

## Requirements

- Node.js 24.12 or newer
- npm

The Firebase packages in the current dependency tree declare Node.js 24.12 or newer.

## Run locally

1. Clone the repository and change into the project directory.
2. Install dependencies:

   ```sh
   npm install --legacy-peer-deps
   ```

   The legacy peer resolver is needed with the current Vite/esbuild dependency declarations.

3. Create a `.env` file in the project root. Set a stable signing secret of at least 32 characters:

   ```env
   PORT=3000
   JWT_SECRET=replace-this-with-a-long-random-secret
   ```

   If `JWT_SECRET` is omitted or shorter than 32 characters, the server creates a random key at startup. Tokens issued before a restart will then no longer verify.

4. Start the development server:

   ```sh
   npm run dev
   ```

5. Open [http://localhost:3000](http://localhost:3000).

The SQLite database is created automatically at `data/auth.db`.

## Google sign-in setup

Google sign-in requires a Firebase project:

1. Enable the Google provider in Firebase Authentication.
2. Add the local and deployed web domains to Firebase Authentication's authorized domains.
3. Configure `firebase-applet-config.json` with the web app configuration for your Firebase project.
4. Set the same Firebase project ID in that file; the server uses it to verify Firebase ID tokens.

Email/password registration works without Google sign-in configuration.

## Available scripts

| Command | Description |
| --- | --- |
| `npm run dev` | Start the Express API and Vite development server |
| `npm run build` | Build the frontend into `dist/` |
| `npm run preview` | Preview the Vite production build |
| `npm start` | Start the server in production mode |
| `npm run lint` | Run the TypeScript compiler without emitting files |

For production, build first and then start the server with `NODE_ENV=production` and the required environment variables configured. The Express server serves the built `dist/` frontend in production mode.

## API overview

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/api/health` | Health check |
| `POST` | `/api/auth/register` | Register with name, email, and password |
| `POST` | `/api/auth/login` | Sign in with email and password |
| `POST` | `/api/auth/google` | Exchange a verified Firebase ID token for a Keystone JWT |
| `POST` | `/api/auth/refresh` | Revoke the current JWT and issue a replacement |
| `POST` | `/api/auth/logout` | Revoke the current JWT |
| `GET` | `/api/auth/me` | Return the authenticated user and token claims |
| `GET` | `/api/auth/events` | Return the authenticated user's sign-in and token events |
| `GET` | `/api/protected/resources` | List the authenticated user's resources |
| `POST` | `/api/protected/resources` | Create a resource |
| `DELETE` | `/api/protected/resources/:id` | Delete one of the authenticated user's resources |

The health check and the register, login, and Google sign-in endpoints are public. Other endpoints require an `Authorization: Bearer <token>` header. Access tokens expire after 15 minutes. The first registered account is assigned the `admin` role; subsequent accounts are assigned `member`.

Example request after signing in:

```sh
curl http://localhost:3000/api/auth/me \
  -H "Authorization: Bearer YOUR_ACCESS_TOKEN"
```

## Security notes

- Use a unique, random `JWT_SECRET` of at least 32 characters outside local development.
- Do not commit `.env` or production credentials.
- The frontend keeps the current Keystone token in React state; it is not persisted across page reloads.
- This project is an authentication demo. Review and harden it for your deployment requirements before using it with production users or sensitive data.
