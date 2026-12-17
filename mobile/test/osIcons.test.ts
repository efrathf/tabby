import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { OS_ICONS, detectOs, osIconForeground } from '../src/osIcons.ts'
import { hostsFromPayload, readDetectedOs, setDetectedOs } from '../src/hosts.ts'

test('desktop and mobile use the same generated OS file', () => {
    const desktop = readFileSync(new URL('../../tabby-core/src/osIcons.ts', import.meta.url), 'utf-8')
    const mobile = readFileSync(new URL('../src/osIcons.ts', import.meta.url), 'utf-8')
    assert.equal(mobile, desktop, 'run: node scripts/generate-os-icons.mjs <svg folder>')
})

const osRelease = (id: string, pretty: string, like = ''): string =>
    `NAME="x"\nVERSION="1"\nID=${id}\n${like ? `ID_LIKE="${like}"\n` : ''}PRETTY_NAME="${pretty}"\n`

test('reads /etc/os-release of common servers', () => {
    const cases: [string, string, string, string][] = [
        ['ubuntu', 'Ubuntu 24.04.1 LTS', '', 'ubuntu'],
        ['debian', 'Debian GNU/Linux 12 (bookworm)', '', 'debian'],
        ['"rocky"', 'Rocky Linux 9.4 (Blue Onyx)', 'rhel centos fedora', 'rocky'],
        ['"almalinux"', 'AlmaLinux 9.4', 'rhel centos fedora', 'almalinux'],
        ['"rhel"', 'Red Hat Enterprise Linux 9.4 (Plow)', 'fedora', 'rhel'],
        ['"centos"', 'CentOS Stream 9', 'rhel fedora', 'centos'],
        ['fedora', 'Fedora Linux 40 (Server Edition)', '', 'fedora'],
        ['arch', 'Arch Linux', '', 'arch'],
        ['alpine', 'Alpine Linux v3.20', '', 'alpine'],
        ['"opensuse-leap"', 'openSUSE Leap 15.6', 'suse opensuse', 'opensuse'],
        ['"sles"', 'SUSE Linux Enterprise Server 15 SP5', '', 'suse'],
        ['"amzn"', 'Amazon Linux 2023', 'fedora', 'amzn'],
        ['"ol"', 'Oracle Linux Server 9.4', 'fedora', 'ol'],
        ['raspbian', 'Raspbian GNU/Linux 12 (bookworm)', 'debian', 'raspbian'],
        ['pop', 'Pop!_OS 22.04 LTS', 'ubuntu debian', 'pop'],
        ['kali', 'Kali GNU/Linux Rolling', 'debian', 'kali'],
        ['nixos', 'NixOS 24.05 (Uakari)', '', 'nixos'],
    ]
    for (const [id, pretty, like, want] of cases) {
        const os = detectOs(osRelease(id, pretty, like))
        assert.deepEqual(os, { id: want, name: pretty }, id)
    }
})

test('unknown distributions fall back to ID_LIKE, then to Linux', () => {
    assert.equal(detectOs(osRelease('mycorp', 'MyCorp OS 3', 'rhel fedora'))?.id, 'rhel')
    assert.equal(detectOs(osRelease('weird', 'Weird Linux'))?.id, 'linux')
    assert.equal(detectOs('ID=foo\r\nNAME=Foo\r\nVERSION=2\r\n')?.name, 'Foo 2')
})

test('Windows, macOS, FreeBSD and plain uname', () => {
    // cmd: the Unix commands fail, then `ver` answers
    assert.deepEqual(detectOs("'cat' is not recognized as an internal or external command,\r\noperable program or batch file.\r\n\r\nMicrosoft Windows [Version 10.0.20348.2655]\r\n"),
        { id: 'windows', name: 'Windows 10.0.20348.2655' })
    // PowerShell 5.1 refuses `||`
    assert.equal(detectOs("The token '||' is not a valid statement separator in this version.\n    + CategoryInfo : ParserError\n    + FullyQualifiedErrorId : InvalidEndOfLine\nThe term 'cat' is not recognized as the name of a cmdlet")?.id, 'windows')
    assert.deepEqual(detectOs('Darwin 23.6.0\n'), { id: 'macos', name: 'macOS' })
    assert.deepEqual(detectOs('FreeBSD 14.1-RELEASE\n'), { id: 'freebsd', name: 'FreeBSD 14.1-RELEASE' })
    assert.deepEqual(detectOs('Linux 6.1.0-18-amd64\n'), { id: 'linux', name: 'Linux 6.1.0-18-amd64' })
    assert.equal(detectOs(''), null)
    assert.equal(detectOs('Permission denied'), null)
})

test('every icon has a title, color and path; light colors get a dark logo', () => {
    for (const [id, icon] of Object.entries(OS_ICONS)) {
        assert.ok(icon.title && /^#[0-9A-F]{6}$/i.test(icon.color) && icon.path.length > 20, id)
    }
    assert.equal(osIconForeground('#FCC624'), '#111111')
    assert.equal(osIconForeground('#E95420'), '#ffffff')
})

test('detectedOs is read from the synced profile and written back like desktop', () => {
    const items = { 'profile:a': { id: 'a', type: 'ssh', name: 'web', options: { host: 'h.invalid' } } }
    assert.equal(hostsFromPayload({ format: 1, items })[0].os, null)

    const updated = setDetectedOs(items, 'a', { id: 'ubuntu', name: 'Ubuntu 24.04 LTS' })
    assert.deepEqual(updated['profile:a'].detectedOs, { id: 'ubuntu', name: 'Ubuntu 24.04 LTS' })
    assert.deepEqual(hostsFromPayload({ format: 1, items: updated })[0].os, { id: 'ubuntu', name: 'Ubuntu 24.04 LTS' })
    assert.equal(items['profile:a']['detectedOs' as never], undefined, 'input untouched')
    // same value: the very same object back, so nothing is saved
    assert.equal(setDetectedOs(updated, 'a', { id: 'ubuntu', name: 'Ubuntu 24.04 LTS' }), updated)
    assert.equal(setDetectedOs(items, 'missing', { id: 'ubuntu', name: 'x' }), items)

    assert.equal(readDetectedOs({ id: '__proto__', name: 'x' }), null)
    assert.equal(readDetectedOs({ id: 'nope' }), null)
    assert.deepEqual(readDetectedOs({ id: 'debian' }), { id: 'debian', name: 'Debian' })
})
