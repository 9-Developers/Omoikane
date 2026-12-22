// Package config loads the service configuration and secrets.
//
// Settings that are safe to commit live in a JSON file:
//
//	{
//	  "forgejo_url": "https://git.example.com",
//	  "repositories": [
//	    {
//	      "forgejo": "owner/public-repo",
//	      "github": "owner/public-repo",
//	      "findings": "code-scanning"
//	    },
//	    {
//	      "forgejo": "owner/private-repo",
//	      "github": "owner/private-repo",
//	      "findings": "annotations"
//	    }
//	  ]
//	}
//
// Secrets never go in that file. Each is read from an environment variable,
// or from the file named by the same variable with a _FILE suffix:
//
//   - OMOIKANE_FORGEJO_TOKEN
//   - OMOIKANE_FORGEJO_WEBHOOK_SECRET
//   - OMOIKANE_GITHUB_APP_ID
//   - OMOIKANE_GITHUB_PRIVATE_KEY
//   - OMOIKANE_GITHUB_WEBHOOK_SECRET
package config
