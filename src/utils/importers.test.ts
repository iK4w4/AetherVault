import { describe, expect, it } from 'vitest';
import {
  import1PasswordData,
  importBitwardenData,
  importGenericCsvData,
  importProtonData,
  parseImportedTime,
} from './importers';
import { exportBitwardenCsv, sanitizeCsvCell } from './exporters';

describe('importBitwardenData (JSON)', () => {
  it('keeps extra URIs as custom fields and reports unknown types as skipped', () => {
    const data = JSON.stringify({
      encrypted: false,
      folders: [],
      items: [
        {
          type: 1,
          name: 'Multi',
          login: {
            username: 'u',
            password: 'p',
            totp: null,
            uris: [{ uri: 'https://a.example.com' }, { uri: 'https://b.example.com' }],
          },
        },
        { type: 5, name: 'Mystery' },
      ],
    });
    const { entries, skipped } = importBitwardenData(data);
    expect(entries).toHaveLength(1);
    expect(entries[0].url).toBe('https://a.example.com');
    expect(entries[0].customFields.map((f) => f.value)).toContain('https://b.example.com');
    expect(skipped).toHaveLength(1);
    expect(skipped[0]).toContain('Mystery');
  });

  it('throws the encrypted marker for password-protected exports', () => {
    expect(() =>
      importBitwardenData(JSON.stringify({ encrypted: true, data: 'x' }))
    ).toThrowError('ENCRYPTED_BITWARDEN_EXPORT');
  });
});

describe('importBitwardenData (CSV)', () => {
  it('splits custom fields on the first ": " and never trims values', () => {
    const csv = [
      'folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp',
      ',,login,Site,,"Note: value: with colon",,https://x.example.com,user,pass,',
    ].join('\n');
    const { entries } = importBitwardenData(csv);
    expect(entries).toHaveLength(1);
    expect(entries[0].customFields[0].label).toBe('Note');
    expect(entries[0].customFields[0].value).toBe('value: with colon');
  });

  it('splits a multi-URI login_uri cell: first is the URL, rest are fields', () => {
    const csv = [
      'folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp',
      ',,login,Multi,,,,"https://a.example.com,https://b.example.com",user,pass,',
    ].join('\n');
    const { entries } = importBitwardenData(csv);
    expect(entries).toHaveLength(1);
    expect(entries[0].url).toBe('https://a.example.com');
    expect(entries[0].customFields.map((f) => f.value)).toContain('https://b.example.com');
  });

  it('sniffs semicolon delimiters', () => {
    const csv = [
      'folder;favorite;type;name;notes;fields;reprompt;login_uri;login_username;login_password;login_totp',
      ';;login;Semi;;;;https://s.example.com;user;pass;',
    ].join('\n');
    const { entries } = importBitwardenData(csv);
    expect(entries).toHaveLength(1);
    expect(entries[0].title).toBe('Semi');
    expect(entries[0].username).toBe('user');
  });
});

describe('importProtonData', () => {
  it('reads vault-nested items and maps login/card/note', () => {
    const data = JSON.stringify({
      vaults: {
        v1: {
          items: [
            {
              data: {
                type: 'login',
                metadata: { name: 'P Login', note: '' },
                content: {
                  itemUsername: 'pu',
                  itemEmail: '',
                  password: 'pp',
                  urls: ['https://p.example.com', 'https://p2.example.com'],
                  totpUri: '',
                },
              },
            },
            {
              data: {
                type: 'alias',
                metadata: { name: 'Alias item' },
                content: {},
              },
            },
          ],
        },
      },
    });
    const { entries, skipped } = importProtonData(data);
    expect(entries).toHaveLength(1);
    expect(entries[0].username).toBe('pu');
    expect(entries[0].customFields.map((f) => f.value)).toContain('https://p2.example.com');
    expect(skipped).toHaveLength(1);
  });

  it('does not resurrect trashed items (state 2)', () => {
    const data = JSON.stringify({
      vaults: {
        v1: {
          items: [
            {
              state: 2,
              data: {
                type: 'login',
                metadata: { name: 'Deleted Login', note: '' },
                content: { itemUsername: 'gone', password: 'x', urls: [] },
              },
            },
          ],
        },
      },
    });
    const { entries, skipped } = importProtonData(data);
    expect(entries).toHaveLength(0);
    expect(skipped.some((s) => s.includes('Deleted Login'))).toBe(true);
  });
});

describe('importGenericCsvData', () => {
  it('detects KeePassXC headers and keeps group as tag + TOTP', () => {
    const csv = [
      'Group,Title,Username,Password,URL,Notes,TOTP',
      'Web,K Site,kuser,kpass,https://k.example.com,note,JBSWY3DPEHPK3PXP',
    ].join('\n');
    const { entries } = importGenericCsvData(csv);
    expect(entries).toHaveLength(1);
    expect(entries[0].title).toBe('K Site');
    expect(entries[0].tags).toEqual(['Web']);
    expect(entries[0].totpSecret).toBe('JBSWY3DPEHPK3PXP');
  });

  it('detects LastPass headers', () => {
    const csv = [
      'url,username,password,extra,name,grouping,fav',
      'https://l.example.com,luser,lpass,lnote,L Site,LG,1',
    ].join('\n');
    const { entries } = importGenericCsvData(csv);
    expect(entries[0].title).toBe('L Site');
    expect(entries[0].favorite).toBe(true);
    expect(entries[0].notes).toBe('lnote');
  });

  it('keeps rows after an unquoted quote inside a field', () => {
    const csv = [
      'url,username,password,extra,name,grouping,fav',
      'https://q.example.com,quser,my"pass,,Q Site,,0',
      'https://r.example.com,ruser,rpass,,R Site,,0',
    ].join('\n');
    const { entries } = importGenericCsvData(csv);
    expect(entries).toHaveLength(2);
    expect(entries[0].password).toBe('my"pass');
    expect(entries[1].title).toBe('R Site');
  });

  it('detects Firefox headers and derives the title from the host', () => {
    const csv = [
      'url,username,password,httpRealm,formActionOrigin,guid,timeCreated',
      'https://f.example.com/login,fuser,fpass,,https://f.example.com,,1',
    ].join('\n');
    const { entries } = importGenericCsvData(csv);
    expect(entries[0].title).toBe('f.example.com');
  });

  it('detects Dashlane headers and keeps the otpSecret TOTP + secondary usernames', () => {
    // Real Dashlane credentials.csv: the TOTP column is
    // otpSecret (newer exports: otpUrl) — never "totp".
    const csv = [
      'username,username2,username3,title,password,note,url,category,otpSecret',
      'john,john@example.com,,D Site,dpass,dnote,https://d.example.com,Web,JBSWY3DPEHPK3PXP',
    ].join('\n');
    const { entries } = importGenericCsvData(csv);
    expect(entries).toHaveLength(1);
    expect(entries[0].totpSecret).toBe('JBSWY3DPEHPK3PXP');
    expect(entries[0].customFields.map((f) => f.value)).toContain('john@example.com');
  });

  it('detects Safari / Apple Passwords headers including OTPAuth', () => {
    const csv = [
      'Title,URL,Username,Password,Notes,OTPAuth',
      'S Site,https://s.example.com,suser,spass,snote,otpauth://totp/S?secret=JBSWY3DPEHPK3PXP',
    ].join('\n');
    const { entries } = importGenericCsvData(csv);
    expect(entries).toHaveLength(1);
    expect(entries[0].title).toBe('S Site');
    expect(entries[0].totpSecret).toContain('JBSWY3DPEHPK3PXP');
  });

  it('does not strip a genuine leading apostrophe from foreign exports', () => {
    // The formula-apostrophe strip mirrors THIS app's own
    // exporter and applies on the Bitwarden path only.
    const csv = [
      'name,url,username,password,note',
      "C Site,https://c.example.com,cuser,'@home,",
    ].join('\n');
    const { entries } = importGenericCsvData(csv);
    expect(entries[0].password).toBe("'@home");
  });
});

describe('exportBitwardenCsv + sanitizeCsvCell', () => {
  it('neutralizes spreadsheet formulas', () => {
    expect(sanitizeCsvCell('=2+5')).toBe("'=2+5");
    expect(sanitizeCsvCell('+SUM(A1:A2)')).toBe("'+SUM(A1:A2)");
    expect(sanitizeCsvCell('@cmd')).toBe("'@cmd");
    expect(sanitizeCsvCell('-2+3')).toBe("'-2+3");
    expect(sanitizeCsvCell('normal')).toBe('normal');
    expect(sanitizeCsvCell(' spaced')).toBe(' spaced');
  });

  it('round-trips through the Bitwarden importer', () => {
    const csv = exportBitwardenCsv([
      {
        id: 'x1',
        category: 'login',
        title: 'Round Trip',
        favorite: true,
        tags: [],
        notes: 'a note',
        customFields: [],
        createdAt: 1,
        updatedAt: 1,
        username: 'rt-user',
        password: 'rt-pass',
        url: 'https://rt.example.com',
        totpSecret: '',
      },
    ]);
    const { entries } = importBitwardenData(csv);
    expect(entries).toHaveLength(1);
    expect(entries[0].title).toBe('Round Trip');
    expect(entries[0].username).toBe('rt-user');
    expect(entries[0].password).toBe('rt-pass');
  });

  it('round-trips a password that already starts with an apostrophe + formula char', () => {
    // The exporter must add a SECOND apostrophe here: with
    // only the value's own one, the importer's inverse strip
    // would eat it and hand back "=abc123".
    expect(sanitizeCsvCell("'=abc123")).toBe("''=abc123");
    expect(sanitizeCsvCell("''=abc123")).toBe("'''=abc123");
    expect(sanitizeCsvCell("'@home")).toBe("''@home");
    expect(sanitizeCsvCell("'plain")).toBe("'plain");
    for (const pw of ["'=abc123", "''=abc123", "'@home", "'  =abc123"]) {
      const csv = exportBitwardenCsv([
        {
          id: 'x3',
          category: 'login',
          title: 'Apostrophe PW',
          favorite: false,
          tags: [],
          notes: '',
          customFields: [],
          createdAt: 1,
          updatedAt: 1,
          username: 'au',
          password: pw,
          url: 'https://a.example.com',
          totpSecret: '',
        },
      ]);
      const { entries } = importBitwardenData(csv);
      expect(entries).toHaveLength(1);
      expect(entries[0].password).toBe(pw);
    }
  });

  it('exports an SSN-shaped idNumber under the SSN column, not passport', () => {
    const csv = exportBitwardenCsv([
      {
        id: 'x4',
        category: 'identity',
        title: 'ID',
        favorite: false,
        tags: [],
        notes: '',
        customFields: [],
        createdAt: 1,
        updatedAt: 1,
        fullName: 'A Person',
        idNumber: '123-45-6789',
      },
    ]);
    const [header, row] = csv.split('\r\n');
    const cols = header.split(',');
    const cells = row.split(',');
    expect(cells[cols.indexOf('identity_ssn')]).toBe('123-45-6789');
    expect(cells[cols.indexOf('identity_passportnumber')]).toBe('');
    // And it round-trips back into the same idNumber.
    const { entries } = importBitwardenData(csv);
    expect(entries[0].idNumber).toBe('123-45-6789');
  });

  it('round-trips a password that starts with a formula character', () => {
    const csv = exportBitwardenCsv([
      {
        id: 'x2',
        category: 'login',
        title: 'Formula PW',
        favorite: false,
        tags: [],
        notes: '',
        customFields: [],
        createdAt: 1,
        updatedAt: 1,
        username: 'fu',
        password: '=abc123',
        url: 'https://f.example.com',
        totpSecret: '',
      },
    ]);
    expect(csv).toContain("'=abc123");
    const { entries } = importBitwardenData(csv);
    expect(entries).toHaveLength(1);
    expect(entries[0].password).toBe('=abc123');
  });
});

describe('round2 — malformed JSON nesting does not crash imports', () => {
  it('Bitwarden: a null element inside fields is skipped, real fields survive', () => {
    const data = JSON.stringify({
      encrypted: false,
      items: [
        {
          type: 1,
          name: 'Null Fields',
          fields: [null, { name: 'PIN', value: '1234', type: 1 }, 'garbage'],
          login: { username: 'u', password: 'p', uris: [] },
        },
      ],
    });
    const { entries } = importBitwardenData(data);
    expect(entries).toHaveLength(1);
    expect(entries[0].customFields).toHaveLength(1);
    expect(entries[0].customFields[0].label).toBe('PIN');
    expect(entries[0].customFields[0].hidden).toBe(true);
  });

  it('1Password: null sections / null fields / null field lists are skipped', () => {
    const data = JSON.stringify({
      accounts: [
        {
          vaults: [
            {
              items: [
                {
                  categoryUuid: '001',
                  overview: { title: 'Nullish Login' },
                  details: {
                    loginFields: [
                      null,
                      { designation: 'username', value: 'onep-user' },
                      { designation: 'password', value: 'onep-pass' },
                    ],
                    sections: [
                      null,
                      { fields: null },
                      {
                        fields: [
                          null,
                          { title: 'Nickname', value: { string: 'nick' } },
                        ],
                      },
                    ],
                  },
                },
              ],
            },
          ],
        },
      ],
    });
    const { entries } = import1PasswordData(data);
    expect(entries).toHaveLength(1);
    expect(entries[0].username).toBe('onep-user');
    // Login section fields are kept now (they used to be dropped).
    expect(entries[0].customFields.map((f) => f.value)).toContain('nick');
  });
});

describe('round2 — 1Password JSON details', () => {
  it('date-typed section fields import as ISO dates instead of vanishing', () => {
    const data = JSON.stringify({
      items: [
        {
          categoryUuid: '004',
          overview: { title: 'Person' },
          details: {
            sections: [
              {
                fields: [
                  { title: 'Birth date', value: { date: 631152000 } }, // 1990-01-01 UTC
                  { title: 'First name', value: { string: 'Ada' } },
                ],
              },
            ],
          },
        },
      ],
    });
    const { entries } = import1PasswordData(data);
    expect(entries).toHaveLength(1);
    expect(entries[0].category).toBe('identity');
    expect(entries[0].customFields.map((f) => f.value)).toContain('1990-01-01');
  });

  it('card expiry in compact YYYYMM form is normalized to MM/YY', () => {
    const data = JSON.stringify({
      items: [
        {
          categoryUuid: '002',
          overview: { title: 'Card' },
          details: {
            sections: [
              {
                fields: [
                  { id: 'ccnum', title: 'Card Number', value: { string: '4111111111111111' } },
                  { id: 'expiry', title: 'Expiry', value: { string: '203012' } },
                ],
              },
            ],
          },
        },
      ],
    });
    const { entries } = import1PasswordData(data);
    expect(entries).toHaveLength(1);
    expect(entries[0].cardExpiry).toBe('12/30');
  });

  it('keeps unix-second item timestamps', () => {
    const data = JSON.stringify({
      items: [
        {
          categoryUuid: '001',
          createdAt: 1609459200,
          updatedAt: 1640995200,
          overview: { title: 'Timed' },
          details: { loginFields: [{ designation: 'username', value: 'u' }] },
        },
      ],
    });
    const { entries } = import1PasswordData(data);
    expect(entries[0].createdAt).toBe(1609459200000);
    expect(entries[0].updatedAt).toBe(1640995200000);
  });
});

describe('round2 — Proton details', () => {
  it('keeps the license number when a passport and SSN are also present', () => {
    const data = JSON.stringify({
      items: [
        {
          data: {
            type: 'identity',
            metadata: { name: 'Full ID', note: '' },
            content: {
              fullName: 'A Person',
              passportNumber: 'P1234567',
              socialSecurityNumber: '123-45-6789',
              licenseNumber: 'LIC-42',
            },
          },
        },
      ],
    });
    const { entries } = importProtonData(data);
    expect(entries).toHaveLength(1);
    expect(entries[0].idNumber).toBe('P1234567');
    const labels = entries[0].customFields.map((f) => `${f.label}=${f.value}`);
    expect(labels).toContain('SSN=123-45-6789');
    expect(labels).toContain('License Number=LIC-42');
  });

  it('a totp extra field fills totpSecret instead of becoming a visible plain field', () => {
    const data = JSON.stringify({
      items: [
        {
          data: {
            type: 'login',
            metadata: { name: 'TOTP Login', note: '' },
            content: { itemUsername: 'pu', password: 'pp', urls: [] },
            extraFields: [
              { type: 'totp', name: '2FA', data: { content: 'JBSWY3DPEHPK3PXP' } },
              { type: 'text', name: 'Note field', data: { content: 'hello' } },
            ],
          },
        },
      ],
    });
    const { entries } = importProtonData(data);
    expect(entries).toHaveLength(1);
    expect(entries[0].totpSecret).toBe('JBSWY3DPEHPK3PXP');
    expect(
      entries[0].customFields.some((f) => f.value === 'JBSWY3DPEHPK3PXP' && !f.hidden)
    ).toBe(false);
    expect(entries[0].customFields.map((f) => f.value)).toContain('hello');
  });
});

describe('round2 — Bitwarden JSON identity Title + timestamps', () => {
  it('keeps the identity Title as a custom field (CSV already did)', () => {
    const data = JSON.stringify({
      encrypted: false,
      items: [
        {
          type: 4,
          name: 'ID',
          identity: { title: 'Dr', firstName: 'Ada', lastName: 'Lovelace' },
        },
      ],
    });
    const { entries } = importBitwardenData(data);
    expect(entries[0].customFields.map((f) => `${f.label}=${f.value}`)).toContain('Title=Dr');
    expect(entries[0].fullName).toBe('Ada Lovelace');
  });

  it('keeps creationDate / revisionDate instead of the import time', () => {
    const data = JSON.stringify({
      encrypted: false,
      items: [
        {
          type: 1,
          name: 'Timed',
          creationDate: '2020-01-02T03:04:05.000Z',
          revisionDate: '2021-06-07T08:09:10.000Z',
          login: { username: 'u', password: 'p', uris: [] },
        },
      ],
    });
    const { entries } = importBitwardenData(data);
    expect(entries[0].createdAt).toBe(Date.parse('2020-01-02T03:04:05.000Z'));
    expect(entries[0].updatedAt).toBe(Date.parse('2021-06-07T08:09:10.000Z'));
  });
});

describe('round2 — generic CSV details', () => {
  it('imports Safari exports that have no OTPAuth column', () => {
    const csv = [
      'Title,URL,Username,Password,Notes',
      'Old Safari,https://old.example.com,su,sp,sn',
    ].join('\n');
    const { entries } = importGenericCsvData(csv);
    expect(entries).toHaveLength(1);
    expect(entries[0].title).toBe('Old Safari');
    expect(entries[0].username).toBe('su');
  });

  it('recovers the rows after an unterminated quote instead of swallowing the tail', () => {
    const csv = [
      'url,username,password,extra,name,grouping,fav',
      'https://a.example.com,auser,"oops,,A Site,,0',
      'https://b.example.com,buser,bpass,,B Site,,0',
    ].join('\n');
    const { entries } = importGenericCsvData(csv);
    expect(entries).toHaveLength(2);
    expect(entries.map((e) => e.title)).toEqual(['A Site', 'B Site']);
    expect(entries[1].password).toBe('bpass');
  });

  it('keeps Firefox timeCreated / timePasswordChanged', () => {
    const csv = [
      'url,username,password,httpRealm,formActionOrigin,guid,timeCreated,timeLastUsed,timePasswordChanged',
      'https://f.example.com,fuser,fpass,,https://f.example.com,,1609459200000,1640995200000,1625097600000',
    ].join('\n');
    const { entries } = importGenericCsvData(csv);
    expect(entries[0].createdAt).toBe(1609459200000);
    expect(entries[0].updatedAt).toBe(1640995200000);
    expect(entries[0].passwordUpdatedAt).toBe(1625097600000);
  });
});

describe('parseImportedTime', () => {
  it('handles ISO strings and epoch seconds / ms / µs', () => {
    expect(parseImportedTime('2021-01-01T00:00:00.000Z')).toBe(1609459200000);
    expect(parseImportedTime(1609459200)).toBe(1609459200000);
    expect(parseImportedTime(1609459200000)).toBe(1609459200000);
    expect(parseImportedTime(1609459200000000)).toBe(1609459200000);
    expect(parseImportedTime('1609459200')).toBe(1609459200000);
  });
  it('returns null for junk', () => {
    expect(parseImportedTime('not a date')).toBeNull();
    expect(parseImportedTime(0)).toBeNull();
    expect(parseImportedTime(undefined)).toBeNull();
    expect(parseImportedTime(null)).toBeNull();
  });
});
