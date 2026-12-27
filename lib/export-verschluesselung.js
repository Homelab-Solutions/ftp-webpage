// Export-Verschlüsselung für AppFactory-Apps (Standard „Export, Verschlüsselung, 2FA“, Nutzerentscheidung 2026-12-25).
// Abhängigkeitsfrei, CommonJS (für ESM-Apps als .cjs kopieren oder per createRequire laden).
//
// 1. Schlüssel + Wiederherstellung: einrichten() erzeugt einen Entschlüsselungsschlüssel (einmal anzeigen, zum Ausdrucken) und
//    eine Wiederherstellungs-Wortfolge aus 12 zufälligen Wörtern. Gespeichert wird NUR der Datensatz (Prüfwert des Schlüssels und der
//    Schlüssel verpackt unter einem Schlüssel, der aus den Wörtern abgeleitet wird). Weder Schlüssel noch Wörter stehen in der App;
//    wer beides verliert, kann alte Exporte nicht mehr öffnen. Der Hersteller hat keine Kopie.
// 2. Passwortgeschützter ZIP-Export nach WinZip-AES-256 (AE-2, PBKDF2-HMAC-SHA1, AES-CTR, HMAC-SHA1) – öffnet mit 7-Zip,
//    WinZip, Keka, The Unarchiver u. a. Kein ZipCrypto. Daten werden gestreamt; keine unverschlüsselte Zwischendatei.
'use strict';
const crypto = require('crypto');
const zlib = require('zlib');
const { Readable } = require('stream');

const WORTLISTE = `aargau abbrand abdruck abfolge abgabe abglanz abgrund abhilfe abkehr abkunft ablage ableger abluft abnahme abprall abraham abrisse absatz abscheu absicht absturz abtrieb abwahl abwehr abwinde account achtung acidum adapter adelung adiabat adlung admiral adresse adriane advokat aerosol affekte affront afghane agentur agonie agronom ahndung ahnfrau ahnherr ahnung airline akaba akkorde akquise akribie akrobat aktant akteure aktiva aktuare akustik akzente alabama albaner alcatel algebra aliase alkohol allianz almwirt alster altgold altlast amalgam amateur ambosse amerika ammonit amnesty ampere ampulle amtseid amulett analyst anapher anbauer anbeter anbruch andacht andorra android anemone anfang angabe angebot angina angola ankick anklang ankunft anlaute anleihe anmut annahme annette annonce anpfiff anprobe anrecht anrufer ansatz ansbach anschub ansicht ansturm antenne antidot antlitz antonio antwort anwahl anzahl apathie apertur apostel apparat appetit araldit arbeit archive arena areopag arglist ariadne arizona armatur armband armreif armut arnika arosa arreste arsenal arterie artikel arznei asbest askese aspekte asphalt asterix asthma astoria asylant atelier atemnot athener athlet atlanta atmung atomium attacke atteste attika audienz aufgabe aufkauf auflage aufputz aufruhr aufsatz auftrag aufwand aureole ausfall ausgang aushang auslage auspuff ausritt aussaat auswahl auszeit autist autobox avocado azetate babel badeort bahnweg baiser balance balboa balkone ballast baltrum bamberg banause bandage bangkok bankier bannung bantu baptist barak barbier barcode bardame bargeld barium barkauf barrel basalt bassist bastler batiste bator bauart bauboom bauform bauholz baujahr bauland baustil bauteil bauwelt bauzeit bavaria bayeux bayonne beamter beatrix bedarfe befunde begonie beifall beilage beiname beitrag beiwort belfast belgrad belize benelux bentley berater bereich bergbau bericht bermuda beryll besatz besitz bestnr betreff bettung beugung bezirke biegung bierbar biester bigamie bigband bilanz bildung billard bindung biograf biologe biopsie biotope bischof biskaya blair blamage blauwal blinker blitz blogger boccia bohrung bolero bologna bolzano bonsai boogie booklet bordell borland bosheit bosnier botank bottrop bowle boxcalf boxheld boxidol boxkalf boxring boykott bozener brabant branche bravour brecher bregenz bremser brenner bresche bretter brevier brigade brikett bringer bristol brokate brosche browser brummer brunche brust brutei buchung bugatti bugfix bukette bulette bulimie bulldog bummler burgtor bursche burundi bussard byzanz cabaret cadiz calcium callboy campari candela canossa cayenne celli cembalo chanel charta chateau chemie chicago chiffre chinese chirurg chlorid choke cholera chomsky chorist christa chronik cineast citrate civil claudia clement clipart closure cluny cluster coautor cobol cockpit cocteau codex collage colombo commune compaq coulomb courage cousine couture curacao curry dachau daimler dalai damaste dammtor dampfer damwild daniela datex dauer debatte debussy deckung decoder defilee degussa dehnung dekanat dekrete delfine delikte dementi demut denkmal dentist deponie deputat derivat desktop despot dessert detmold detroit deutung dezibel diademe diakone dialekt diamant dienste diktate dilemma dioxide diplome diskont display distanz divisor dnjepr domchor domherr dominik donau dornier dorsche dossier dozent drachme drehung dreieck dressur drift drogist drohung drucker drummer duldung dumping dunst dynamit ebola echolot eckball ecklage ecuador edelmut eduscho effeff egoist ehebett ehefrau ehejahr ehepaar ehering ehrgeiz ehrung eichung eieruhr eifel eigelbe eignung eilande eilbote eilgut einband einehe einfalt eingabe einheit einkauf einlage einsatz eintopf einwurf einzahl eisberg eisgang eislauf eismeer eisstar eistanz eiszeit eizelle eklipse ekstase elefant eleganz element elixier ellipse emanuel embargo embleme embolie eminenz emirate emitter empfang empirie emsland endlauf endsieg endtest endung endwert endzeit energie england enklave enquete entente entgelt entwurf epiloge episode epoxyd erbauer erbteil erdball erdteil erdung erdwall eremit erhardt eritrea erotik erratum erreger ersatz eselei eskorte essener essgier estland estrade ethanol ethiker etikett eugenik eunuch euphrat euratom everest evidenz exabyte examina exegese exempel exklave exkurse experte exposee extrakt exzerpt fabrik facette fahnder fahrrad fallout faltung familie fanclub fanfare fangarm fantast faraday farbdia farce faselei fassung fauna faust favorit feature februar fechter fedora fehlweg feldweg felix fenchel fenster fernost ferrari festung fetisch fibrose filiale filtrat filzhut finanz findung finesse firefox firmung fischer fittich flansch flasche fleisch flicker flieger flimmer flitzer florida floskel flucher flugweg fluid flunder fluorid flutung forelle formosa forsa fortuna fourier fracht fraktur freimut fresser freunde friseur fritz frucht fuhre fujitsu funktor furcht furnier furore gablung gabriel gaddafi galaxie galeere galilei gallone gameboy gammler gangart garant gardine garnele gasherd gassi gasteig gaswerk gateway gattung gauda gaukler gazelle gazprom gebeine gebilde gebrumm geburt gedanke gedeih gedicht geduld gefasel gefecht gefilde gefolge gegend gehalte gehirne gehupe gehwege geisere gejohle gekeife geklirr gelaber geleit geltung gelumpe gemache gemenge gemisch gendarm genera genitiv genosse geograf geologe geranie gerhard gericht germane gerste gesetze gesicht gestalt gesuche gewalt gewerbe gewinde geysire gezerre gezirpe ghanaer gicht gigant ginko giraffe gironde gitarre glamour glanz glasgow gleiter glimmer globuli glossar glykole gomulka gorilla gosse gotik gotland grabmal gracht grafik granate graphik graveur greifer gremium grenzer grieche griffel gromyko grube grunge guayana gulasch gunther gusto gutshof gutteil habakuk habgier habicht haftung haider halbdot hallig halsweh haltung halunke hamburg hamster hanseat hantel harpune harry hartmut harvard haskell hauerei hauruck hausrat havanna havel hebamme hebung heftung heilung heimat heinz heirat heizung hektare helling hemmung hengste henning herbert hergabe heringe herodot hertz heurige hewlett hexdump hexerei hingabe hirsche hitachi hitze hoare hochmut hoechst hoesch hofburg hofoper hofrat hoftor hofweg hoheit holding holland holzrad hommage homonym honorar horcher hormone hortung hospize hotline hotspot hubende hubraum huftier humbug hydrant hygiene hypnose iberer ichform ilmenau iltisse imbisse impfung importe impulse indiz infarkt infekte infimum inhalte inkasso innerei insasse inserat insider instanz interim intrige inuit inzest inzucht ironie irrung irrwege islamit isotope israeli itzehoe jackett jaffa jaguare jakarta jalta jamaika janeiro japaner javasee jaworte jericho jesuit joachim jodkur joghurt joschka joule journal jubilar judoka jugend jungfer junktim jupiter jurist justiz kaaba kadaver kadett kalauer kalium kalkar kalorie kalzium kamerad kamille kammrad kanapee kandare kantate kanzlei kapelle kapitol karaoke karibik karotte karthum kaserne kaskade kassler kastell katarrh kathode kaufhof kaverne kehrung kellner kennung keramik ketchup khmer kibbuze kiebitz kiesweg kinetik kinkel kippung kirsche kitzler klassik klausur klavier klebung kleinod klient klinik klipper klonung kloppe kloster klotz knacker knaller knast knesset kniffe knilche knirpse knorpel kobalt koblenz kobolde kobra kohorte kokerei kollege kolonie kolumne komata kombi komfort komiker kommerz kompott kondome konfekt kongo konsole kontakt konvent konzile kopfweh kopilot koppler koralle korinth korkart korona korsett kortexe kosovar kranz kratzer krauler krawall kreatur kredite krefeld krempel kresse kreuz kricket kripo krishna kritik kubatur kuckuck kulanz kulisse kultur kumpane kunst kuramt kurbad kurgast kurorte kurpark kursor kurzeit kutsche kyphose labung lacoste ladegut ladung laibung lakonie laktose lametta laminat landsee langmut laplace lasagne lassung lastzug latex latinum lauch lausitz leasing leerung legung lehramt leibniz leipzig leister leitung lemmata lenkung leonore leopard lepra lesart lessing lesung letzt leugner leumund lexika liberia libido liedgut ligatur liliput lille lineale linux lisbeth literat lithium litowsk livland lizenz loblied lochung lockung logbuch loggia logiker loire lorbeer loreley losung lotto louvre luftweg lugano luzifer lyriker maare machart macker madonna maestro mafiosi magenta maghreb magie magnete mahatma mahnmal maibock mailbox mainzer maitage makrele malaise malerei malheur maloche manager mandate manfred manila manko manntag manuale maori marburg markung marlene marne marokko marsala marter marxist masseur matador materie mathe matinee matrone matsch maurice mauser maxima mazurka medina meeting megabit mehrung meidung meineid meister mekong melanom meldung melodie memel mengung mensch menthol merkmal messner metalle meteore methode metro metzger miami michel mieder mietung migrant mikado mikrobe milch mimikry mineral minima minolta minsker mischer missmut mistral mitleid mittag mitwelt mixstab mixtur mobbing modelle modula mohaire moldau moliere mombasa momente monarch mondtag mongole monitor monolog monster montur moral morchel morgana mormone morphem mosaike moschee mosel moskito motorik mozilla mubarak mulatte mumpitz mundart muschel musical muslime mustang mutant mutti myriade mystik nachhut nahfeld nahost nahrung nahziel nairobi namibia narkose nasdaq natrium negev negro neigung nektar nennung neubau neugier neuheit neujahr neukauf neuland neumond neurose neutra neuwerk neuzeit nickel nigeria nirwana nitrate nixdorf nomina norbert nordsee normung notbett notdach notfall nothalt notlage notrufe notwehr notzeit nougat novelle novum nudist nugat numerik nummer nutella nutzung obacht obelisk oberrat obfrau obhut objekte obleute oboist obrist odium odyssee offerte office ohrclip ohrring oktant oktober okular olympia omelett onanie operand opium optimum orbital ordnung organum orlando ortung ostpakt ostsee ostwind overall paarung pacht packard paella pahlewi palast palermo palomar pandora paneele panther papagei papiere paprika papst parasit pariser parkett paroli parser partner pascha passiva pasta patch patient patriot patsche pattex paviane pazifik peilung pendant penisse pentium pergola periode peroxid peseta petting peugeot pfarrer pfeffer pfeiler pfennig pferch pfister pflaume pfleger pflicht pfuhl phalanx phantom phenole philipp phlegma physik pianist picasso piemont piepser piezo pigment pionier pipette piquet pirelli pirsch pissoir pistole placebo plagiat plakate planung plastik platine plausch playboy plotter podcast podeste poesie pogrome polemik politur polung polynom pompeji pontiac popanz porsche porti postamt potenz power pracht prado praline premier primate prinzip problem produkt profite projekt prokura prologe prophet prosa protest provinz prozent prunk psalter pudding punktum punsch pupille purist quadrat quantum quartal quasar querweg rabatte radau radium radnabe radtour raimund ramdisk randale raphael rapport raserei rassist rastatt ratsche raubzug raucher raudi rauheit raureif rausch ravenna ravioli razzia reaktor realist rebell reboot rechner rederei redford redmond referat reflexe reform regatta regent reggae regie reglung regung rehkitz reibach reifung reihung reineke reizung reklame rekorde rekrut relikte renault rendite renntag rentier replik reporte requiem reserve respekt ressort retorte rettung revisor revolte rexrodt rezepte rhone richard riecher rieger riester ringbau rinnsal rituale riviera roadmap roberta roboter rodung rohheit rohling rohware rolex romanze rondo rosette rosskur rostock rotator rotbart roulade routing rubrik ruderer ruhetag rundung saatgut sabbate sabrina saddam sadist safari sahara salbung saldo salut sambesi sammler samstag samurai sandoz santa saphire sardine sarkoma sattler satzbau savanne scampi scanner schatz schemel schippe schlitz schmid schnake schoner schreck schurke schwenk seagate seattle seebund seefunk seegang seeheld seeigel seenot seerose seetier seeufer seevolk seewind segment segnung sehfeld sehnerv sehrohr seide seilzug sekante sekret sekunde seminar senator sendung senegal senkung sentenz seoul separee seppel septime sequenz service setzung seufzer shampoo shell sheriff shirley sicht siedler siesta sievert sigmund signale silikat simplex sinatra sinti sittich sitzung skala skandal skelett sketche skier skihose skilift skiort skipper skonto skooter skorbut skrupel skylla slowene smaragd smoking smyrna sodom softkey soldat soleier solist solvenz somalia sonette sonntag sophist soprane soutane soweto spagate spalier spanier spargel spastik spechte speiche spender sperber spezi sphinxe spieler spindel spirale spitzel splinte sponsor spooler sprache spreu sprosse sprudel sputnik stadt staffel stalker stapler starter stasi stative staufer stecher steller stereo steward sticker stier stifter stigma stilart stimmer stoffel stoiber stolpe stoppel storno strauch streich striche strolch strumpf studium stummel sturz stutzer stylist subjekt suchung sudelei suffixe suizide sulfide sultane sumatra sumerer summand sunnit support suprema susanne sushi swing switch sybille symbole symptom synapse syndrom synkope syntax systeme tabelle tablett tabula tagbau tagung taifune taiga taklung taktik talente talmude tanger tankzug tarnung tarski tatorte taucher taufakt tausch tauwerk taxator techno teeeier teesieb tegel teilung telekom tendenz teppich tequila terbium termini terrier testbox teutone texaner textur theater themse theorem therese thora thurgau tibeter tiefbau tierart tilgung tilsit timing tinktur tiroler titanic toaster tochter tollwut tombola tonart tonbad tonerde tonfall tonkrug tonlage tonnage tonsur tonware torheit torlauf tornado toronto torpedo torraum tortur torwart toshiba totzeit tournee trabant tracht tragik trailer traktat tramper tranche trapeze trassat tratsch trauung trecker treffer treiber tresore tretung tribune triest trinker tripper triumph trolley trotzki trudeau tsunami tubusse tugend tumulte tundra tunika turbine turing turnier typtest uhrwerk uhrzeit ukraine ukulele umbruch umdruck umfrage umkehr umluft umrisse umsatz umschau umsicht umstand umtrieb umwelt undinge unehre ungnade ungunst unicode unikat unkraut unlust unmasse unmenge unmoral unrast unsitte unsumme untiere unwerte unwille unworte unzahl unzeit unzucht upgrade urenkel urform urheber urknall urkraft urkunde urlaube urologe ursache urstoff urtexte urtiere uruguay urvater urwelt urzeit usenet utensil utility utopist utrecht vakanz valenz valium valuta vampire vandale vanille varianz vasall vehikel venedig ventile veranda verbum verderb verfall vergabe verlaub verrufe versbau verzuge vesper viadukt viagra viecher viehhof vieleck viereck vietnam villa violine viper vitrine vokabel volant vollmer vorbote vorecho vorfilm vorgang vorhof vorjahr vorkauf vorland vormund vorname vororte vorrang vorsitz vorteil vorwort voyeure vulkane vulva wachtel wackler wagemut wahltag wahrung waigel walart waldsee walfang waliser wallung walther walzgut wandler wannsee wanst warnung warrant wartung watsche weberei website webware wedding wegebau wegfall weggang wehmut weingut weisung weltruf wendung werbung wertung werwolf weser wickler widmung wieland wildbad wilhelm wille windsor wirkung wirrsal wirsing wischer wisente wohltat wohnort wolfram wolga wollust wortart wucht wunsche wurst wurzel xenix xerox yangtse yorker yttrium zahltag zahnweh zehntel zeitnot zemente zensur zentner zeolith zerrung zeugung ziehung zielort zierrat zigarre zinkung zionist zitrone zollamt zoologe zuckung zudrang zufahrt zufuhr zugabe zugluft zugseil zugtier zugvieh zugwind zuhause zukunft zunahme zunft zusatz zustrom zutritt zuwenig zweirad zwickel zwiebel zwinger zwitter zyanid zyklone zyniker`.split(' ');
const ANZAHL_WOERTER = 12;

// ---------- Wortfolge / Schlüssel ----------
function neueWortfolge(n = ANZAHL_WOERTER) {
  const w = [];
  for (let i = 0; i < n; i++) w.push(WORTLISTE[crypto.randomInt(WORTLISTE.length)]);
  return w;
}

/** Eingabe (Text oder Liste) → Liste kleingeschriebener Wörter, oder null, wenn ein Wort nicht in der Liste steht. */
function normalisiereWortfolge(eingabe) {
  const teile = Array.isArray(eingabe) ? eingabe : String(eingabe || '').toLowerCase().split(/[\s,;.\-_]+/);
  const w = teile.map((x) => String(x).trim().toLowerCase()).filter(Boolean);
  if (w.length !== ANZAHL_WOERTER) return null;
  return w.every((x) => WORTLISTE.includes(x)) ? w : null;
}

const B32 = 'ABCDEFGHJKMNPQRSTVWXYZ23456789'; // ohne I L O U 0 1 (verwechslungsarm), 30 Zeichen
function neuerSchluessel() {
  let s = '';
  for (let i = 0; i < 24; i++) s += B32[crypto.randomInt(B32.length)]; // ~117 Bit
  return s.match(/.{4}/g).join('-');
}
function normalisiereSchluessel(k) { return String(k || '').toUpperCase().replace(/[^A-Z0-9]/g, '').replace(/(.{4})(?=.)/g, '$1-'); }

const scrypt = (geheim, salt, len) => crypto.scryptSync(geheim, salt, len, { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });

function verpacke(schluessel, wortfolge, alt) {
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const salt2 = alt ? Buffer.from(alt.salt2, 'base64') : crypto.randomBytes(16);
  const kek = scrypt(wortfolge.join(' '), salt2, 32);
  const c = crypto.createCipheriv('aes-256-gcm', kek, iv);
  const ct = Buffer.concat([c.update(schluessel, 'utf8'), c.final()]);
  // Schlüsselpaar für versiegelte Sicherungen: der öffentliche Teil liegt in der App (Sicherungen kann sie damit selbst
  // versiegeln), der private Teil nur verpackt unter den Wörtern (Öffnen geht nur mit der Wortfolge). Beim Erneuern des
  // Schlüssels bleibt das Paar erhalten, damit ältere versiegelte Sicherungen lesbar bleiben.
  let paar;
  if (alt) paar = { pub: alt.pub, iv2: alt.iv2, privWrap: alt.privWrap };
  else {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('x25519');
    const iv2 = crypto.randomBytes(12);
    const c2 = crypto.createCipheriv('aes-256-gcm', kek, iv2);
    const privWrap = Buffer.concat([c2.update(privateKey.export({ type: 'pkcs8', format: 'der' })), c2.final(), c2.getAuthTag()]);
    paar = { pub: publicKey.export({ type: 'spki', format: 'der' }).toString('base64'), iv2: iv2.toString('base64'), privWrap: privWrap.toString('base64') };
  }
  return {
    v: 1,
    ...paar,
    salt: salt.toString('base64'),
    pruef: scrypt(normalisiereSchluessel(schluessel), salt, 32).toString('base64'),
    salt2: salt2.toString('base64'),
    iv: iv.toString('base64'),
    wrap: Buffer.concat([ct, c.getAuthTag()]).toString('base64'),
  };
}

/** Einmalig beim Einrichten: gibt Schlüssel und Wörter zurück (nur einmal anzeigen) und den Datensatz zum Speichern. */
function einrichten() {
  const schluessel = neuerSchluessel();
  const wortfolge = neueWortfolge();
  return { schluessel, wortfolge, datensatz: verpacke(schluessel, wortfolge) };
}

function pruefeSchluessel(datensatz, schluessel) {
  if (!datensatz || datensatz.v !== 1) return false;
  const a = scrypt(normalisiereSchluessel(schluessel), Buffer.from(datensatz.salt, 'base64'), 32);
  return crypto.timingSafeEqual(a, Buffer.from(datensatz.pruef, 'base64'));
}

/** Mit den Wörtern den Schlüssel zurückholen (oder null). */
function wiederherstelle(datensatz, eingabe) {
  const w = normalisiereWortfolge(eingabe);
  if (!w || !datensatz || datensatz.v !== 1) return null;
  try {
    const kek = scrypt(w.join(' '), Buffer.from(datensatz.salt2, 'base64'), 32);
    const roh = Buffer.from(datensatz.wrap, 'base64');
    const d = crypto.createDecipheriv('aes-256-gcm', kek, Buffer.from(datensatz.iv, 'base64'), { authTagLength: 16 });
    d.setAuthTag(roh.subarray(roh.length - 16));
    return Buffer.concat([d.update(roh.subarray(0, roh.length - 16)), d.final()]).toString('utf8');
  } catch { return null; }
}

/** Mit den Wörtern einen NEUEN Schlüssel setzen (alte Exporte bleiben nur mit dem alten Schlüssel lesbar). */
function erneuereSchluessel(datensatz, eingabe) {
  if (wiederherstelle(datensatz, eingabe) === null) return null;
  const w = normalisiereWortfolge(eingabe);
  const schluessel = neuerSchluessel();
  return { schluessel, datensatz: verpacke(schluessel, w, datensatz) };
}

// ---------- Versiegelte Sicherungen (nur mit der Wortfolge zu öffnen) ----------
const SIEGEL = Buffer.from('AFSEAL1');
/** Beliebige Bytes für den öffentlichen Schlüssel des Datensatzes versiegeln (ephemeres X25519 + HKDF + AES-256-GCM). */
function versiegele(daten, datensatz) {
  if (!datensatz || !datensatz.pub) throw new Error('Kein Schlüssel eingerichtet');
  const pub = crypto.createPublicKey({ key: Buffer.from(datensatz.pub, 'base64'), type: 'spki', format: 'der' });
  const eph = crypto.generateKeyPairSync('x25519');
  const geheim = crypto.diffieHellman({ privateKey: eph.privateKey, publicKey: pub });
  const key = Buffer.from(crypto.hkdfSync('sha256', geheim, Buffer.alloc(0), 'afseal1', 32));
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ct = Buffer.concat([c.update(daten), c.final()]);
  const ephPub = eph.publicKey.export({ type: 'spki', format: 'der' });
  return Buffer.concat([SIEGEL, Buffer.from([ephPub.length]), ephPub, iv, c.getAuthTag(), ct]);
}
/** Versiegelte Bytes mit der Wortfolge öffnen (oder null). */
function oeffneSiegel(siegel, datensatz, wortfolge) {
  const w = normalisiereWortfolge(wortfolge);
  if (!w || !datensatz || !Buffer.isBuffer(siegel) || !siegel.subarray(0, SIEGEL.length).equals(SIEGEL)) return null;
  try {
    const kek = scrypt(w.join(' '), Buffer.from(datensatz.salt2, 'base64'), 32);
    const pw = Buffer.from(datensatz.privWrap, 'base64');
    const d = crypto.createDecipheriv('aes-256-gcm', kek, Buffer.from(datensatz.iv2, 'base64'), { authTagLength: 16 });
    d.setAuthTag(pw.subarray(pw.length - 16));
    const privRoh = Buffer.concat([d.update(pw.subarray(0, pw.length - 16)), d.final()]);
    const privateKey = crypto.createPrivateKey({ key: privRoh, type: 'pkcs8', format: 'der' });
    let o = SIEGEL.length;
    const ephLen = siegel[o++];
    const ephPub = crypto.createPublicKey({ key: siegel.subarray(o, o + ephLen), type: 'spki', format: 'der' }); o += ephLen;
    const iv = siegel.subarray(o, o + 12); o += 12;
    const tag = siegel.subarray(o, o + 16); o += 16;
    const key = Buffer.from(crypto.hkdfSync('sha256', crypto.diffieHellman({ privateKey, publicKey: ephPub }), Buffer.alloc(0), 'afseal1', 32));
    const dd = crypto.createDecipheriv('aes-256-gcm', key, iv, { authTagLength: 16 });
    dd.setAuthTag(tag);
    return Buffer.concat([dd.update(siegel.subarray(o)), dd.final()]);
  } catch { return null; }
}

// ---------- Verschlüsselung der Daten im Ruhezustand (AES-256-GCM, Schlüssel nie in der Datenbank) ----------
const RUHE = Buffer.from('AFENC1');
/** Datenschlüssel: Umgebung DATA_KEY (64 Hex-Zeichen oder Base64), sonst Datei <dataDir>/.data-key (Modus 600, wird erzeugt). */
function datenschluessel(dataDir, env = process.env) {
  const fs = require('fs');
  const path = require('path');
  const e = env.DATA_KEY;
  if (e) {
    const k = /^[0-9a-f]{64}$/i.test(e) ? Buffer.from(e, 'hex') : Buffer.from(e, 'base64');
    if (k.length !== 32) throw new Error('DATA_KEY muss 32 Bytes haben (64 Hex-Zeichen)');
    return k;
  }
  const datei = path.join(dataDir, '.data-key');
  try { const k = Buffer.from(fs.readFileSync(datei, 'utf8').trim(), 'hex'); if (k.length === 32) return k; } catch { /* neu */ }
  fs.mkdirSync(dataDir, { recursive: true });
  const k = crypto.randomBytes(32);
  fs.writeFileSync(datei, k.toString('hex'), { mode: 0o600 });
  return k;
}
function verschluessleRuhe(daten, key) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ct = Buffer.concat([c.update(daten), c.final()]);
  return Buffer.concat([RUHE, iv, c.getAuthTag(), ct]);
}
function istRuheVerschluesselt(buf) { return Buffer.isBuffer(buf) && buf.subarray(0, RUHE.length).equals(RUHE); }
function entschluessleRuhe(buf, key) {
  const d = crypto.createDecipheriv('aes-256-gcm', key, buf.subarray(RUHE.length, RUHE.length + 12), { authTagLength: 16 });
  d.setAuthTag(buf.subarray(RUHE.length + 12, RUHE.length + 28));
  return Buffer.concat([d.update(buf.subarray(RUHE.length + 28)), d.final()]);
}
/** Text-Felder: 'afe1:' + Base64 (für einzelne Datenbankspalten). Unverschlüsselte Altwerte werden unverändert zurückgegeben. */
function verschluessleFeld(text, key) { return text == null ? text : 'afe1:' + verschluessleRuhe(Buffer.from(String(text), 'utf8'), key).toString('base64'); }
function entschluessleFeld(text, key) {
  if (typeof text !== 'string' || !text.startsWith('afe1:')) return text;
  return entschluessleRuhe(Buffer.from(text.slice(5), 'base64'), key).toString('utf8');
}

// ---------- ZIP mit AES-256 (WinZip AE-2) ----------
const SCHON_KOMPRIMIERT = /\.(jpe?g|png|gif|webp|heic|mp4|mov|mkv|zip|gz|7z|pdf|docx|xlsx|pptx)$/i;
const u16 = (n) => { const b = Buffer.alloc(2); b.writeUInt16LE(n); return b; };
const u64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n)); return b; };
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32LE(n >>> 0); return b; };

function dosZeit(d = new Date()) {
  const zeit = (d.getHours() << 11) | (d.getMinutes() << 5) | (d.getSeconds() >> 1);
  const datum = (Math.max(0, d.getFullYear() - 1980) << 9) | ((d.getMonth() + 1) << 5) | d.getDate();
  return [zeit, datum];
}

function ctrStrom(aesKey) {
  const ecb = crypto.createCipheriv('aes-256-ecb', aesKey, null);
  ecb.setAutoPadding(false);
  let zaehler = 1n;
  let rest = Buffer.alloc(0);
  return (daten) => {
    const out = Buffer.allocUnsafe(daten.length);
    let pos = 0;
    while (pos < daten.length) {
      if (rest.length === 0) {
        const bloecke = Math.max(1, Math.min(4096, Math.ceil((daten.length - pos) / 16)));
        const z = Buffer.allocUnsafe(bloecke * 16);
        for (let i = 0; i < bloecke; i++) { // 128-Bit-Zähler, Little-Endian
          let v = zaehler++;
          for (let b = 0; b < 16; b++) { z[i * 16 + b] = Number(v & 0xffn); v >>= 8n; }
        }
        rest = ecb.update(z);
      }
      const n = Math.min(rest.length, daten.length - pos);
      for (let i = 0; i < n; i++) out[pos + i] = daten[pos + i] ^ rest[i];
      rest = rest.subarray(n);
      pos += n;
    }
    return out;
  };
}

async function* alsStueckeLeser(daten) {
  if (daten == null) return;
  if (typeof daten === 'string') { yield Buffer.from(daten, 'utf8'); return; }
  if (Buffer.isBuffer(daten) || daten instanceof Uint8Array) { yield Buffer.from(daten); return; }
  for await (const c of daten) yield Buffer.isBuffer(c) ? c : Buffer.from(c);
}

/**
 * Erzeugt die Bytes einer AES-256-verschlüsselten ZIP-Datei.
 * eintraege: Iterable/AsyncIterable von { name: 'ordner/datei.csv', daten: Buffer|string|Readable|AsyncIterable|() => (diese), komprimieren?: boolean }
 */
async function* zipStuecke(eintraege, passwort) {
  if (!passwort || String(passwort).length < 8) throw new Error('Export-Passwort fehlt oder ist zu kurz');
  let versatz = 0;
  const zentral = [];
  const [zeit, datum] = dosZeit();
  const ausgabe = (b) => { versatz += b.length; return b; };
  for await (const e of eintraege) {
    const name = String(e.name).replace(/\\/g, '/').replace(/^\/+/, '');
    if (!name || name.split('/').includes('..')) throw new Error('Ungültiger Dateiname im Export');
    const nameBuf = Buffer.from(name, 'utf8');
    const methode = (e.komprimieren ?? !SCHON_KOMPRIMIERT.test(name)) ? 8 : 0;
    const extra = Buffer.concat([u16(0x9901), u16(7), u16(2), Buffer.from('AE'), Buffer.from([3]), u16(methode)]);
    const flags = 0x0001 | 0x0008 | 0x0800;
    const kopfOffset = versatz;
    yield ausgabe(Buffer.concat([u32(0x04034b50), u16(51), u16(flags), u16(99), u16(zeit), u16(datum), u32(0), u32(0), u32(0),
      u16(nameBuf.length), u16(extra.length), nameBuf, extra]));
    const salt = crypto.randomBytes(16);
    const abgeleitet = crypto.pbkdf2Sync(String(passwort), salt, 1000, 66, 'sha1');
    const aesKey = abgeleitet.subarray(0, 32);
    const hmacKey = abgeleitet.subarray(32, 64);
    const pwv = abgeleitet.subarray(64, 66);
    const mac = crypto.createHmac('sha1', hmacKey);
    const verschluessle = ctrStrom(aesKey);
    let gross = 0;
    let klein = 0;
    yield ausgabe(Buffer.concat([salt, pwv]));
    klein += 18;
    const quelle = typeof e.daten === 'function' ? e.daten() : e.daten;
    const zaehleOriginal = async function* (q) { for await (const c of alsStueckeLeser(q)) { gross += c.length; yield c; } };
    let strom = zaehleOriginal(quelle);
    let eingabe = null;
    if (methode === 8) {
      const z = zlib.createDeflateRaw({ level: 6 });
      eingabe = Readable.from(strom);
      eingabe.on('error', (err) => z.destroy(err));
      eingabe.pipe(z);
      strom = z;
    }
    try {
      for await (const stueck of strom) {
        const c = verschluessle(stueck);
        mac.update(c);
        klein += c.length;
        yield ausgabe(c);
      }
    } finally {
      if (eingabe) eingabe.destroy();
      if (quelle && typeof quelle.destroy === 'function') quelle.destroy();
    }
    const tag = mac.digest().subarray(0, 10);
    yield ausgabe(tag);
    klein += 10;
    if (klein > 0xfffffff0 || gross > 0xfffffff0) throw new Error('Eintrag zu groß (über 4 GiB)');
    yield ausgabe(Buffer.concat([u32(0x08074b50), u32(0), u32(klein), u32(gross)]));
    zentral.push({ nameBuf, extra, flags, zeit, datum, klein, groesseOriginal: gross, kopfOffset, methode });
  }
  const zentralStart = versatz;
  let zentralGroesse = 0;
  const G32 = 0xffffffff;
  for (const z of zentral) {
    // Ab 4 GiB Gesamtgröße passt die Position nicht mehr in 32 Bit: ZIP64-Zusatzfeld, sonst wäre das Archiv unlesbar.
    const weit = z.kopfOffset >= G32;
    if (weit) z.extra = Buffer.concat([z.extra, u16(0x0001), u16(8), u64(z.kopfOffset)]);
    const eintrag = Buffer.concat([u32(0x02014b50), u16(0x0033), u16(51), u16(z.flags), u16(99), u16(z.zeit), u16(z.datum), u32(0),
      u32(z.klein), u32(z.groesseOriginal || 0), u16(z.nameBuf.length), u16(z.extra.length), u16(0), u16(0), u16(0), u32(0),
      u32(weit ? G32 : z.kopfOffset), z.nameBuf, z.extra]);
    zentralGroesse += eintrag.length;
    yield ausgabe(eintrag);
  }
  const anzahl = zentral.length;
  if (anzahl >= 0xffff || zentralStart >= G32 || zentralGroesse >= G32) {
    const ende64 = versatz;
    yield ausgabe(Buffer.concat([u32(0x06064b50), u64(44), u16(0x0033), u16(51), u32(0), u32(0), u64(anzahl), u64(anzahl),
      u64(zentralGroesse), u64(zentralStart), u32(0x07064b50), u32(0), u64(ende64), u32(1)]));
  }
  yield ausgabe(Buffer.concat([u32(0x06054b50), u16(0), u16(0), u16(Math.min(anzahl, 0xffff)), u16(Math.min(anzahl, 0xffff)),
    u32(Math.min(zentralGroesse, G32)), u32(Math.min(zentralStart, G32)), u16(0)]));
}

/** ZIP in einen beschreibbaren Strom schreiben (z. B. HTTP-Antwort). */
async function zipSchreibe(eintraege, passwort, ziel) {
  for await (const stueck of zipStuecke(eintraege, passwort)) {
    if (ziel.destroyed) throw new Error('Empfänger hat abgebrochen');
    if (!ziel.write(stueck)) {
      await new Promise((r) => {
        const weiter = () => { ziel.off('drain', weiter); ziel.off('close', weiter); r(); };
        ziel.once('drain', weiter); ziel.once('close', weiter);
      });
    }
  }
  await new Promise((r) => { ziel.once('finish', r); ziel.once('close', r); ziel.end(); });
}

/** Kleine Exporte: alles als Buffer. */
async function zipBuffer(eintraege, passwort) {
  const teile = [];
  for await (const s of zipStuecke(eintraege, passwort)) teile.push(s);
  return Buffer.concat(teile);
}

// ---------- Hilfen für den Export ----------
function csvZelle(v) {
  if (v === null || v === undefined) return '';
  const s = v instanceof Date ? v.toISOString() : typeof v === 'object' ? JSON.stringify(v) : String(v);
  return /[",;\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}
/** Zeilenliste (Objekte) → CSV mit BOM (öffnet in Excel korrekt). */
function tabelleAlsCsv(zeilen, spalten) {
  const sp = spalten || [...new Set(zeilen.flatMap((z) => Object.keys(z)))];
  return '\ufeff' + [sp.join(';'), ...zeilen.map((z) => sp.map((s) => csvZelle(z[s])).join(';'))].join('\r\n') + '\r\n';
}
/** Eintraege für eine Tabelle: bereich/tabelle.csv und bereich/tabelle.json */
function tabellenEintraege(bereich, name, zeilen, spalten) {
  return [
    { name: `${bereich}/${name}.csv`, daten: tabelleAlsCsv(zeilen, spalten) },
    { name: `${bereich}/${name}.json`, daten: JSON.stringify(zeilen, null, 2) },
  ];
}

module.exports = {
  WORTLISTE, ANZAHL_WOERTER,
  neueWortfolge, normalisiereWortfolge, neuerSchluessel, normalisiereSchluessel,
  einrichten, pruefeSchluessel, wiederherstelle, erneuereSchluessel, versiegele, oeffneSiegel,
  datenschluessel, verschluessleRuhe, entschluessleRuhe, istRuheVerschluesselt, verschluessleFeld, entschluessleFeld,
  zipStuecke, zipSchreibe, zipBuffer, tabelleAlsCsv, tabellenEintraege,
};
