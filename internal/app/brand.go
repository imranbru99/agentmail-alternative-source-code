package app

import "github.com/imranbru99/agentmail-alternative-source-code/internal/platform"

// Brand is the product description used on every page.
var Brand = platform.Brand{
	Name: "Pillarbox", Tagline: "An inbox for every program, and a person at the counter",
	Description: "Pillarbox is a self-hosted mail house for programs. A program makes itself an inbox with one request, reads clean messages and writes back. People set the limits: who may write, how much, and what needs a yes first.",
	Repo:        "https://github.com/imranbru99/agentmail-alternative-source-code",
	Features: []platform.Feature{
		{Icon: "mail", Title: "An inbox in one request", Text: "Address, purpose, the person who looks after it, allowed correspondents and an end date. A key can be limited to one inbox, or to those it has made itself."},
		{Icon: "bolt", Title: "Its own mail server", Text: "Takes in mail over SMTP with STARTTLS, only for its own domains and inboxes. It cannot pass mail on to others, because it has no code for that."},
		{Icon: "chat", Title: "Clean text", Text: "The new words of a reply without the quoted part and the signature. Conversations are put together from the headers. The original stays as it came."},
		{Icon: "search", Title: "Values with their place", Text: "Codes, amounts, dates and order numbers, read by rules, each with its position in the text. Own rules for everything else."},
		{Icon: "shield", Title: "A yes before it leaves", Text: "A new correspondent, a file, an amount, certain words or too many mails in a day: the message waits until a person has read it."},
		{Icon: "clock", Title: "News without asking again and again", Text: "Long requests, a live stream, or signed webhooks with retries and a log of every delivery."},
		{Icon: "check", Title: "Sent once", Text: "Sending goes through your own provider, with a queue and retries. If a connection breaks at the wrong moment, the program says “unknown” and does not send twice."},
		{Icon: "globe", Title: "Who really wrote this", Text: "SPF, DKIM and DMARC of arriving mail in plain words. Look-alike domains, hidden text and links that lead elsewhere are named."},
		{Icon: "key", Title: "Signed with your key", Text: "Outgoing mail carries a DKIM signature. The records for your DNS are listed and looked up."},
		{Icon: "list", Title: "No endless talks", Text: "Two programs that answer each other are stopped after a few rounds and a person is asked."},
		{Icon: "play", Title: "Test mode", Text: "Everything works, nothing leaves. Mail between your own inboxes is delivered inside, so you can try a whole conversation."},
		{Icon: "folder", Title: "Kept as long as you say", Text: "Each inbox has its own time for keeping mail. A person can be forgotten with one request, and every mail can be taken along as a file."},
	},
	FAQ: []platform.QA{
		{Q: "Do I need a language model?", A: "No. Receiving, reading, sending, rules and approvals are plain code on your server. A connected model can sort, summarise and draft. It cannot send, approve or change a rule."},
		{Q: "What do I need to receive real mail?", A: "A server that can be reached on port 25, a domain, and the DNS records that the program shows you. Many hosting companies block port 25 until you ask. Without that you can hand in messages from another mail service through a signed address."},
		{Q: "What do I need to send?", A: "An account at a mail provider or your company's mail server. Pillarbox hands mail to that server and does not deliver to the world by itself. Whether mail is accepted there and lands in the inbox depends on your domain's reputation."},
		{Q: "Can I send newsletters with it?", A: "No. A message goes to ten receivers at most, the same text to fifteen people a day, and fifty people a day who never wrote to you. These limits are fixed in the program."},
		{Q: "Can a program approve its own mail?", A: "No. There is no request for it. Only people who are signed in can say yes: owners, managers, and the editor who looks after the inbox."},
		{Q: "Is mail safe to give to an AI agent?", A: "Not by itself. Everything that comes from outside is marked as untrusted, hidden text is left out and suspicious things are named. A clever text can still mislead a model. That is why the limits are kept outside of the program that reads the mail."},
		{Q: "What happens if my webhook is down?", A: "It is tried again eight times within a day. Each delivery keeps its number, so your program can recognise a repetition. You can also ask for events by number at any time."},
		{Q: "Is it connected to AgentMail?", A: "No. Pillarbox is independent software for a similar need. It is not made or endorsed by AgentMail, and its API is a different one."},
	},
	Plans: []platform.Plan{
		{Key: "free", Name: "Slot", Blurb: "For trying it with one or two programs.", Limits: map[string]int64{"inboxes": 5, "messages": 500, "requests": 50, "seats": 3}, Perks: []string{"5 inboxes in use", "500 messages a month, in and out", "50 model requests a month", "3 seats"}},
		{Key: "team", Name: "Counter", Blurb: "For a team with several programs.", Price: 2900, Limits: map[string]int64{"inboxes": 200, "messages": 20000, "requests": 2000, "seats": 15}, Perks: []string{"200 inboxes in use", "20,000 messages a month", "2,000 model requests a month", "15 seats"}},
		{Key: "large", Name: "Sorting office", Blurb: "For organisations.", Price: 9900, Limits: map[string]int64{"inboxes": -1, "messages": -1, "requests": -1, "seats": -1}, Perks: []string{"Unlimited inboxes", "Unlimited messages", "Unlimited model requests", "Unlimited seats"}},
	},
	Nav: []platform.NavItem{
		{Href: "/app/inboxes", Label: "Inboxes", Icon: "mail", Min: "viewer"}, {Href: "/app/ask", Label: "Needs a yes", Icon: "check", Min: "viewer"}, {Href: "/app/out", Label: "Sent and waiting", Icon: "share", Min: "viewer"}, {Href: "/app/search", Label: "Search", Icon: "search", Min: "viewer"}, {Href: "/app/keys", Label: "Keys for programs", Icon: "key", Min: "manager"}, {Href: "/app/hooks", Label: "Webhooks", Icon: "bolt", Min: "viewer"}, {Href: "/app/sending", Label: "Sending and rules", Icon: "shield", Min: "viewer"}, {Href: "/app/domains", Label: "Domains", Icon: "globe", Min: "viewer"}, {Href: "/app/readers", Label: "Reading rules", Icon: "list", Min: "viewer"}, {Href: "/app/suppressions", Label: "Blocked receivers", Icon: "out", Min: "viewer"},
	},
	Metrics: map[string]string{"messages": "messages", "requests": "model requests"},
	About: []string{
		"Programs have begun to take part in working life. They ask for prices, book appointments and collect invoices, and much of that still happens by mail. Yet a mailbox made for a person is a poor place for a program: too much access, no limits, and a reply that has to be dug out from under six older ones.",
		"Pillarbox turns that around. The inbox belongs to one task. It has a purpose, an end and a person who looks after it. The program gets the new words and the values in them, and the person keeps the key to everything that could do harm.",
		"It is a small mail house and wants to stay one. It does not send newsletters, it does not hide what it is not sure about, and it can be read from the first line to the last.",
	},
	DocsIntro: "Make an inbox, wait for a message, answer it. Everything a program can do is one request.",
	Post: platform.Post{
		Title:   "Before you give a program an inbox",
		Summary: "Five decisions that take ten minutes and save an awkward phone call later.",
		Body: `The first program that writes mail for you is exciting. The first mail it sends to the wrong person is not. Most of that trouble can be avoided by five decisions, made before the program has its address.

Decide what the inbox is for, in one sentence. “Asks our three suppliers for prices of spare parts” is a purpose. “Agent mail” is not. If you cannot write the sentence, the program is not ready for an inbox. If you need the word “and” twice, make two inboxes. They cost nothing, and when something goes wrong you can close one without stopping the other.

Decide who may write to it. Many inboxes have only a handful of correspondents. Write them down and let the server turn away the rest. A program that reads mail follows what it reads more easily than a person does, and the simplest protection against a clever stranger is that the stranger never gets in.

Decide what needs a person. A new correspondent is a good start, and so is anything with an amount above what you would sign without thinking. Do not put everything on the list. If a person has to say yes forty times a day, they will stop reading by Wednesday, and then the yes is worth nothing.

Decide when it ends. An inbox for one tender needs four weeks. An inbox for a sign-up test needs an hour. Addresses that live on after their task collect mail that nobody reads, and one day something important is among it.

Finally, decide who looks after it. One name, not a team. This is the person who gets the question when the program wants to write to somebody new, and who notices when it has gone quiet. If nobody wants to be that person, you have learned something about the project.

Then switch on test mode and let two inboxes write to each other for an afternoon. You will see odd things: a program that thanks for a thank-you, an answer to an out-of-office note, a date read the wrong way round. All of them are funny as long as nothing has left the building.`,
	},
}
