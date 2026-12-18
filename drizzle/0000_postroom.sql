CREATE TABLE challenges (owner TEXT NOT NULL, domain TEXT NOT NULL, token TEXT NOT NULL, expires INTEGER NOT NULL, PRIMARY KEY(owner,domain));
--> statement-breakpoint
CREATE TABLE domains (domain TEXT PRIMARY KEY NOT NULL, owner TEXT NOT NULL, created INTEGER NOT NULL);
--> statement-breakpoint
CREATE TABLE mailboxes (address TEXT PRIMARY KEY NOT NULL, owner TEXT NOT NULL, created INTEGER NOT NULL);
--> statement-breakpoint
CREATE TABLE incoming (id TEXT PRIMARY KEY NOT NULL, address TEXT NOT NULL, payload TEXT, created INTEGER NOT NULL);
--> statement-breakpoint
CREATE TABLE outgoing (id TEXT PRIMARY KEY NOT NULL, owner TEXT NOT NULL, address TEXT NOT NULL, payload TEXT, state TEXT NOT NULL, created INTEGER NOT NULL, lease TEXT, updated INTEGER NOT NULL);
--> statement-breakpoint
CREATE TABLE transport (key TEXT PRIMARY KEY NOT NULL, updated INTEGER NOT NULL);
--> statement-breakpoint
CREATE INDEX outgoing_queue ON outgoing(state,created);
--> statement-breakpoint
CREATE INDEX inbox_by_address ON incoming(address,created);
