import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const cwd = fileURLToPath(new URL('./target/', import.meta.url));
mkdirSync(cwd, { recursive: true });

function download(url, name, sha256) {
    execFileSync('curl', ['-fsSL', '--max-time', '180', '-o', name, url], { cwd });
    const bytes = readFileSync(cwd + name);
    if (createHash('sha256').update(bytes).digest('hex') !== sha256) {
        throw new Error(`SHA-256 mismatch: ${name}`);
    }
}

download('https://software.verapdf.org/releases/1.30/verapdf-greenfield-1.30.4-installer.zip',
    'vera.zip', '04415ef3f149526a3048b9889723e81320ddf013bd891bcc7f0f297f3eadcc23');
download('https://raw.githubusercontent.com/notofonts/noto-fonts/ffebf8c1ee449e544955a7e813c54f9b73848eac/hinted/ttf/NotoSans/NotoSans-Regular.ttf',
    'NotoSans-Regular.ttf', 'b85c38ecea8a7cfb39c24e395a4007474fa5a4fc864f6ee33309eb4948d232d5');
const installer = 'verapdf-izpack-installer-1.30.4.jar';
execFileSync('unzip', ['-jo', 'vera.zip', `verapdf-greenfield-1.30.4/${installer}`], { cwd });
writeFileSync(cwd + 'install.xml', `<AutomatedInstallation langpack="eng">
    <com.izforge.izpack.panels.htmlhello.HTMLHelloPanel id="welcome"/>
    <com.izforge.izpack.panels.target.TargetPanel id="install_dir">
        <installpath>${cwd.replaceAll('&', '&amp;').replaceAll('<', '&lt;')}cli</installpath>
    </com.izforge.izpack.panels.target.TargetPanel>
    <com.izforge.izpack.panels.packs.PacksPanel id="sdk_pack_select">
        <pack index="0" name="veraPDF GUI" selected="false"/>
        <pack index="1" name="veraPDF CLI" selected="true"/>
        <pack index="2" name="veraPDF Documentation" selected="false"/>
        <pack index="3" name="veraPDF Sample Plugins" selected="false"/>
    </com.izforge.izpack.panels.packs.PacksPanel>
    <com.izforge.izpack.panels.install.InstallPanel id="install"/>
    <com.izforge.izpack.panels.finish.FinishPanel id="finish"/>
</AutomatedInstallation>`);
execFileSync('java', ['-Djava.awt.headless=true', '-jar', installer, 'install.xml'], { cwd, stdio: 'inherit' });
