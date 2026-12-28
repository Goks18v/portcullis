// Names that scams borrow, and the only addresses their owners use. Short or common words (LINE, au, UPS) match whole words only.
const R = `amazon|amazon.com amazon.co.uk amazon.co.jp amazon.de amazon.fr amazon.it amazon.es amazon.in amazon.ca amazon.com.au amzn.to amzn.asia amazon.jobs|Amazon,アマゾン
apple|apple.com icloud.com|Apple,iCloud,アップル
microsoft|microsoft.com live.com office.com outlook.com microsoftonline.com office365.com sharepoint.com windows.com|Microsoft,マイクロソフト
google|google.com google.co.jp google.co.uk google.de google.fr google.co.in youtube.com goo.gl gmail.com withgoogle.com googleblog.com|Google
paypal|paypal.com paypal.me|PayPal
netflix|netflix.com|Netflix
facebook|facebook.com fb.com meta.com messenger.com|Facebook
instagram|instagram.com|Instagram
whatsapp|whatsapp.com wa.me|WhatsApp
linkedin|linkedin.com lnkd.in|LinkedIn
ebay|ebay.com ebay.co.uk ebay.de|eBay
dhl|dhl.com dhl.de dhl.co.uk dhl.co.jp|DHL
fedex|fedex.com|FedEx
ups|ups.com|UPS
usps|usps.com|USPS
royalmail|royalmail.com|Royal Mail
evri|evri.com|Evri
kuronekoyamato|kuronekoyamato.co.jp yamato-hd.co.jp|ヤマト運輸,クロネコヤマト
sagawa|sagawa-exp.co.jp|佐川急便
japanpost|japanpost.jp|日本郵便,郵便局
rakuten|rakuten.co.jp rakuten.com rakuten-card.co.jp rakuten-bank.co.jp rakuten.ne.jp rakuten-sec.co.jp|Rakuten,楽天
mercari|mercari.com|Mercari,メルカリ
docomo|docomo.ne.jp nttdocomo.co.jp|docomo,ドコモ
kddi|kddi.com au.com|KDDI
softbank|softbank.jp softbank.co.jp|SoftBank,ソフトバンク
paypay|paypay.ne.jp paypay-bank.co.jp paypay-card.co.jp|PayPay
smbc|smbc.co.jp smbc-card.com|SMBC,三井住友
mufg|mufg.jp|MUFG,三菱UFJ
mizuho|mizuhobank.co.jp mizuho-fg.co.jp mizuhogroup.com|Mizuho,みずほ
saison|saisoncard.co.jp saison-card.com|セゾンカード
eki-net|eki-net.com jreast.co.jp|えきねっと
nta|nta.go.jp|国税庁
hmrc|gov.uk|HMRC,GOV.UK
irs|irs.gov|IRS
chase|chase.com|Chase Bank
wellsfargo|wellsfargo.com|Wells Fargo
bankofamerica|bankofamerica.com|Bank of America
citibank|citi.com citibank.com|Citibank
hsbc|hsbc.com hsbc.co.uk hsbc.com.hk|HSBC
barclays|barclays.co.uk barclays.com|Barclays
lloyds|lloydsbank.com lloydsbank.co.uk|Lloyds
natwest|natwest.com|NatWest
santander|santander.co.uk santander.com santanderbank.com|Santander
icici|icicibank.com|ICICI
hdfc|hdfcbank.com|HDFC
coinbase|coinbase.com|Coinbase
binance|binance.com|Binance
metamask|metamask.io|MetaMask,メタマスク
steam|steampowered.com steamcommunity.com|Steam
discord|discord.com discord.gg|Discord
telegram|telegram.org t.me|Telegram
dropbox|dropbox.com|Dropbox
docusign|docusign.com docusign.net|DocuSign
adobe|adobe.com|Adobe
spotify|spotify.com|Spotify
walmart|walmart.com|Walmart
costco|costco.com costco.co.jp costco.co.uk|Costco
github|github.com|GitHub`;
export const BRANDS = R.split('\n').map(l => { const [key, d, names] = l.split('|'); return { key, domains: d.split(' '), names: names.split(',') }; });
export const SHORT = new Set('bit.ly tinyurl.com t.co is.gd cutt.ly rb.gy t.ly ow.ly goo.gl bit.do shorturl.at rebrand.ly tiny.cc short.gy urlz.fr u.to gg.gg buff.ly s.id v.gd qrco.de shrtco.de bitly.ws x.gd vo.la'.split(' '));
export const FREE = 'blogspot.com weebly.com wixsite.com 000webhostapp.com web.app firebaseapp.com github.io pages.dev workers.dev duckdns.org ngrok.io ngrok-free.app vercel.app netlify.app codesandbox.io glitch.me sites.google.com docs.google.com forms.gle atspace.cc wordpress.com webflow.io herokuapp.com r2.dev myftp.org hopto.org ddns.net godaddysites.com square.site dns-cloud.net jimdofree.com amazonaws.com azurewebsites.net'.split(' ');
export const RISKY = new Set('top xyz icu cyou vip click live buzz tk ml ga cf gq sbs cfd rest monster bond lol zip mov online site shop cc pw work support cam quest win loan'.split(' '));
const TWO = new Set('co.uk org.uk ac.uk gov.uk co.jp ne.jp or.jp go.jp ac.jp ed.jp lg.jp com.au net.au org.au gov.au co.nz co.in gov.in com.br com.mx com.sg com.my com.hk com.tw com.cn co.kr co.za com.tr com.ng com.ar co.id zp.ua com.ua com.pk com.ph com.vn'.split(' '));
export const domainOf = h => { const p = h.split('.'), two = p.slice(-2).join('.'); return h === 'gov.uk' || h.endsWith('.gov.uk') ? 'gov.uk' : p.slice(TWO.has(two) ? -3 : -2).join('.'); };
