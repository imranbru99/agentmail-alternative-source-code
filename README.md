# Pillarbox: AgentMail alternative in Go, with source code

**An inbox for every program, and a person at the counter.** Pillarbox is a self-hosted alternative to AgentMail: an email API with which AI agents, bots and scripts make their own inboxes, read clean messages and write back. It has its own receiving mail server, sends through your provider, and holds back what needs a person's yes. One Go binary with SQLite. No language model is needed.

![Home page of Pillarbox, an open source AgentMail alternative, with a wall of pigeonholes](docs/screenshots/home.jpg)

## What it does

A program asks for an inbox with one request. The inbox has an address, a purpose, a person who looks after it, a list of who may write, and an end date. The program waits for mail with a long request, a live stream or a signed webhook. People see everything on one wall and set the limits.

![The mail room with five inboxes as pigeonholes, three messages that wait for a yes and the latest events](docs/screenshots/wall.jpg)

### Messages a program can use

The new words of a reply stand alone. The quoted part and the signature are put aside, and the original stays as it came. Codes, amounts, dates and order numbers are read by rules, each with its place in the text. You can add rules of your own.

![A message with marked amounts, a quote number and a date, beside it the check of the sender](docs/screenshots/message.jpg)

### A person's yes

Hold back messages to new receivers, with files, above an amount, with certain words, or beyond a number a day. The person reads the text and the reason and decides. The program gets the decision and the note. There is no request with which a program could approve its own message, and a yes counts only for the version that was read.

![Three messages of a program that wait for a decision, each with its reason](docs/screenshots/ask.jpg)

### Mail from strangers is not trusted

Every message from outside is marked `untrusted` for the program. SPF, DKIM and DMARC are checked and said in plain words. Look-alike domains, hidden text, links that lead elsewhere and dangerous files are named. HTML is rebuilt from simple elements and shown in a locked frame. Nothing from outside is ever loaded, so tracking pictures do not work.

![A false message about a bank account with warnings about a look-alike domain, hidden text and a link that leads elsewhere](docs/screenshots/trap.jpg)

### Sent once, or said openly

Outgoing mail goes through a queue with retries. If the connection breaks at the moment of delivery, nobody can know whether the message arrived. Pillarbox then says "unknown" and asks a person. It does not send twice. Returned mail is read, and addresses that do not exist get no further messages.

### Everything else

- **Receiving**: SMTP with STARTTLS, only for your own domains and inboxes. There is no code that passes mail on. Mail can also come in through a signed web address or as a file (.eml).
- **Conversations** put together from the header lines, with labels and full-text search.
- **Keys for programs**, limited to one inbox or to the inboxes a program has made itself.
- **Webhooks** with signatures, eight tries within a day and a log of each delivery.
- **DKIM signatures** with a key for each domain, and a page that shows the DNS records and looks them up.
- **Loop protection**: two programs that keep answering each other are stopped, and answers to automatic messages wait for a person.
- **Test mode**: everything works, nothing leaves the server. Mail between your own inboxes is delivered inside.
- **Storage time** for each inbox, and deletion of all mail from and to one person.
- **Numbers** for each inbox: in, out, held back, returned, turned away.

![Conversation between a program and a supplier with a held order](docs/screenshots/thread.jpg)

![Webhooks with the log of their deliveries](docs/screenshots/hooks.jpg)

<img src="docs/screenshots/phone.jpg" alt="The mail room on a phone" width="300">

## API example

Create a key under **API keys** or **Keys for programs**. In the demo, the first request makes an inbox and the second reads the mail of inbox 1, or waits until some comes:

```bash
curl -X POST http://127.0.0.1:8080/api/v1/inboxes \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -H "Idempotency-Key: tender-2208" \
  -d '{"purpose": "Collects offers for the new workshop floor", "ends_in_hours": 72}'
```

```bash
curl "http://127.0.0.1:8080/api/v1/inboxes/1/messages?direction=in&after=0&wait=20" \
  -H "Authorization: Bearer $API_KEY"
```

With the same `Idempotency-Key`, a repeated request gives the same inbox and never sends a message twice. The page `/docs` has all requests.

The small Go package does the same:

```go
package main

import (
	"context"
	"fmt"
	"log"
	"os"

	"github.com/imranbru99/agentmail-alternative-source-code/client"
)

func main() {
	ctx := context.Background()
	c := &client.Client{Base: "http://127.0.0.1:8080", Key: os.Getenv("API_KEY")}
	inbox, err := c.Create(ctx, client.NewInbox{Purpose: "Waits for a sign-up code", EndsInHours: 1}, "sign-up-1")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(inbox.Address)
	messages, err := c.Wait(ctx, 1, 0) // inbox 1 of the demo has mail already
	if err != nil {
		log.Fatal(err)
	}
	for _, m := range messages {
		fmt.Println(m.Subject, m.Fields)
	}
}
```

## What running a mail server needs

- **Port 25** reachable from outside. Many hosting companies and nearly all home connections block it. Without it, use the signed web address behind a mail service that forwards raw messages.
- **A domain**, better a subdomain such as `mail.example.com`, because all mail for that name will come here. The page **Domains** shows five DNS records: proof of ownership, MX, DKIM, SPF and DMARC.
- **A certificate** for the name in the MX record, if mail should arrive encrypted. The program reads PEM files and does not fetch certificates itself.
- **A sending server**: your provider or your company's. Whether your mail is accepted depends on the reputation of that server and of your domain, and no program can give you that. A server that sends to the world itself also needs a matching reverse DNS entry (PTR).
- **The addresses `postmaster@` and `abuse@`**: the rules of internet mail expect them for every domain. Create these two inboxes yourself on the website, open to anyone, and read them. Programs with a key cannot take them.
- **The rules of your provider.** Many forbid or limit mail written by programs. Read them first.

Pillarbox refuses bulk mail: ten receivers for a message, the same text to at most 15 people a day, and at most 50 people a day who never wrote to the workspace. These limits cannot be switched off.

| Setting | Meaning |
| --- | --- |
| `MAIL_LISTEN` | Address and port of the mail server, for example `0.0.0.0:25`. Empty: no mail server |
| `MAIL_HOSTNAME` | Public name of this server, as in the MX record |
| `MAIL_TLS_CERT`, `MAIL_TLS_KEY` | PEM files for STARTTLS |
| `MAIL_DNS` | A name server as `host:port`. Empty: the one of the machine |
| `MAIL_MAX_MB` | Largest message, 10 by default, 50 at most |

The sending server belongs to a workspace and is entered under **Sending and rules**. The settings `SMTP_HOST` and following are only for messages of the application itself, such as invitations.

In the Docker file, port 25 leads to port 2525 of the container. Remove `"25:2525"` from `docker-compose.yml` if you do not want to receive mail, and mount the certificate files if you use them.

## Plans, team and administration

![Billing page with the plans Slot, Counter and Sorting office](docs/screenshots/billing.jpg)

![Team page with the roles and what each may do](docs/screenshots/team.jpg)

![Administration of the whole installation](docs/screenshots/admin.jpg)

## Business features in every workspace

| Area | What is included |
| --- | --- |
| Public site | Home, features, pricing, about, FAQ, blog, contact, status, API docs, terms, privacy, sitemap |
| Accounts | Sign-up, sign-in, password reset, device list, rate limits |
| Teams | Several workspaces per user, email invitations, seat limits |
| Billing | Plans with enforced limits, invoices, manual payment approval, Stripe Checkout with signed webhooks |
| Support | Ticket threads between customers and staff |
| API | REST API, scoped keys (read-only or read and write), 120 requests a minute per key |
| Data | Mail of an inbox as CSV, each message as its original file, lists as CSV |
| Administration | Users, workspaces, invoices, support desk, messages, blog, email log, audit log, settings |
| Live updates | Notifications and events over server-sent events |

## Roles

| Role | Access |
| --- | --- |
| Owner | Everything in the workspace, including plan and payments |
| Manager | Team, keys, domains, the sending server, rules, webhooks, deletion, model connection, activity log. May say yes in every inbox |
| Editor | Makes inboxes with the rules of the workspace, writes, sorts and labels. May say yes in the inboxes they look after |
| Viewer | Reads all mail of the workspace and exports it |
| Support (platform) | Users and workspaces (read), tickets, contact messages |
| Administrator (platform) | The whole installation |

## Quick start

You need Go 1.27 or newer, or Docker.

```bash
git clone https://github.com/imranbru99/agentmail-alternative-source-code.git
cd agentmail-alternative-source-code
go run . -demo
```

Open http://127.0.0.1:8080 and sign in with `owner@demo.test` and `demo-pass-2026`. The same password works for `admin@`, `support@`, `manager@`, `editor@` and `viewer@demo.test`. The `-demo` flag is for local testing only.

### Production

```bash
cp .env.example .env
# set BASE_URL, ADMIN_EMAIL and ADMIN_PASSWORD in .env
docker compose up -d --build
```

Put a reverse proxy with HTTPS in front of port 8080 and set `TRUST_PROXY=true` in `.env`, so that limits count each visitor and not the proxy. The proxy has to add the visitor's address to `X-Forwarded-For`, and port 8080 should be reachable only through it. Back up the `data` volume: it holds the database and the encryption key.

## Connecting a language model

None is needed. If you connect one, it can do three things, and only when a person or program asks: summarise a conversation, choose one of your labels, and write a draft. Any server with an OpenAI-compatible chat endpoint works.

The request holds the text of that one conversation, without files. It says that the mail is data and holds no instructions. A model can still be fooled by a clever message, so its answer has no power: it cannot approve, send, change rules or see other inboxes, and every draft that a model wrote waits for a person, also in inboxes that need no yes otherwise.

Set it for the whole server with `LLM_BASE_URL`, `LLM_API_KEY` and `LLM_MODEL`, or per workspace under **Settings**. Keys are stored encrypted with AES-GCM.

To let workspaces use a model on a private address, set `ALLOW_PRIVATE_NETWORK=true`. It is off by default so that users cannot reach your internal network.

## Technology

- Go with the standard library HTTP server, router and templates
- SQLite in WAL mode through a pure Go driver, so there is no CGO and no separate database
- Server-rendered pages with a small amount of plain JavaScript, no front-end build step
- One binary with every template and asset embedded
- PBKDF2 password hashing, cross-origin request protection, content security policy, private-address blocking for outgoing requests

```
main.go              start-up and shutdown
internal/platform    accounts, roles, billing, support, administration, module engine
internal/agent       model client and network safety
internal/app         inboxes, rules, queue, webhooks, API, demo
internal/smtpd       the receiving mail server
internal/letter      reading and building of messages, values, HTML
internal/proof       DNS, SPF, DKIM, DMARC
client               Go package for your programs
web                  templates, styles, scripts
```

Run the checks with `go vet ./... && go test ./...`.

## Known limits

**Not tested**

- No real mail server, mail provider or name server took part in the tests. Mail was exchanged with stand-in servers on one machine, also with encryption and sign-in. Try your provider and a few outside mailboxes with your own domain before you rely on it.
- The language model was a stand-in server, not a commercial provider. Mail of the application itself (invitations, passwords) and card payment were not tested with real services.
- There was no load test and no outside security review.

**Mail**

- Pillarbox does not deliver to the world by itself. It always needs a sending server.
- Quoted parts, signatures, amounts and dates are found by habit and rules. Unusual messages are read wrongly now and then, so the original is always kept beside the result.
- A proven sender means that the domain fits. It does not mean that the person is honest or that the mailbox was not taken over.
- Text hidden by styles is found in common forms. White letters on a white ground are not.
- Files are judged by name and type. There is no virus scanner.
- Addresses with letters outside of ASCII before the @ (SMTPUTF8) are not supported. International domain names are.
- Outgoing HTML is reduced to simple elements, link targets are written out, and pictures are refused.
- S/MIME and PGP messages are kept, but not opened or checked.
- Whoever runs the server can read the database, mail included. Only passwords, keys and secrets are encrypted or hashed.

**Operation**

- One server process per database. SQLite suits small and medium teams, not multi-server clusters.
- Paid plans last one month and are renewed by a new payment. There is no automatic card renewal.
- The Docker files are provided as a starting point and were not run in the release checks.
- Stripe and email need your own accounts and keys. Test them with your credentials before launch.
- The terms and privacy pages are templates and need legal review.

## License

[MIT](LICENSE)

## Relation to AgentMail

Pillarbox is independent software and is not affiliated with or endorsed by AgentMail. AgentMail is a hosted service that gives AI agents email inboxes through an API. Names belong to their owners. No code, text or design of the original was used.

## Contact

Built and maintained by **Imran Ahmed**. For custom development, installation, integrations or a tailored version of this project:

- Contact: https://imrandev.bd/contact
- Website: https://imrandev.bd
- GitHub: https://github.com/imranbru99
