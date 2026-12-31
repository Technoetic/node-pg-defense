# 설치, 새 판으로 올리기, 지우기

Antigravity CLI(`agy`), Claude Code(`claude`), Codex(`codex`)에 플러그인을 설치하고, 새 판으로 올리고, 지우는 명령입니다. 여기 적은 명령은 2026-12-26에 Windows 11에서 임시 홈 폴더를 만들어 직접 실행하고 결과를 확인했습니다. 그때 쓴 CLI는 Antigravity CLI 1.6.4, Claude Code 2.1.330과 2.1.358, Codex 0.150.1입니다. macOS와 Linux에서는 이 순서를 직접 실행하지 않았습니다.

`../my-service`, `<폴더>`, `<버전>`은 자기 값으로 바꾸세요. `node`로 시작하는 명령은 **플러그인 폴더**에서 실행합니다.

## 설치기가 하는 일 두 가지

`node scripts/install.cjs`는 다음 두 가지를 차례로 합니다.

1. 플러그인 폴더를 호스트에 등록합니다.
2. `--project`로 지정한 앱의 코드를 고칩니다. 고치는 범위는 [README의 "자동으로 고치는 코드"](../README.md#자동으로-고치는-코드)에 있습니다. 고치기 전 파일은 앱의 `.node-pg-defense/` 폴더에 보관합니다.

앱을 고치지 않고 등록만 하려면 `--no-apply`를 붙입니다. v0.32.0에서 추가한 옵션입니다.

```sh
# 등록만 하기
node scripts/install.cjs --host claude --no-apply

# 등록하고, 앱에서 고칠 곳은 보여 주기만 하기
node scripts/install.cjs --host claude --no-apply --project "../my-service"

# 등록하고, 앱의 코드도 고치기
node scripts/install.cjs --host claude --project "../my-service"
```

### 코드를 고치기 전에 커밋하세요

앱 폴더에서 `git status --short`를 실행했을 때 아무것도 나오지 않으면 시작해도 됩니다. 남은 변경이 있으면 먼저 커밋하세요. 그래야 설치가 끝난 뒤 `git diff`에 설치기가 바꾼 줄만 나옵니다. `.node-pg-defense/` 폴더는 `git status`에 나타나지 않습니다.

가장 최근의 자동 수정은 이 명령으로 되돌립니다.

```sh
node scripts/pg-defense.cjs restore --project "../my-service"
```

v0.34.0 이하로 고친 것을 되돌릴 때는 `--own-history`를 붙입니다. 그때의 수정 기록에는 어느 폴더에서 만들었는지가 적혀 있지 않습니다. 이 폴더에서 `apply`를 직접 실행했을 때만 붙이세요. 남에게 받은 프로젝트에 `.node-pg-defense/`가 들어 있었다면 붙이지 마세요.

프로젝트를 복사하거나 다른 디스크로 옮긴 뒤에는 그 전에 고친 것을 `restore`로 되돌리지 못합니다. 그때는 [손으로 되돌립니다](#앱의-코드를-고치다가-멈췄을-때). 같은 디스크 안에서 옮겼으면 그대로 되돌릴 수 있습니다.

## 호스트별 명령

| 하려는 일 | Antigravity CLI | Claude Code | Codex |
| --- | --- | --- | --- |
| **설치** (앱은 그대로) | `node scripts/install.cjs --host agy --no-apply` | `node scripts/install.cjs --host claude --no-apply` | `node scripts/install.cjs --host codex --no-apply` |
| **새 폴더에 받은 새 판으로 올리기** | 새 폴더에서 설치 명령 실행 | 새 폴더에서 설치 명령 실행 | 새 폴더에서 설치 명령 실행 |
| **같은 폴더에서 올리기** | `git fetch --tags`<br>`git checkout v<버전>`<br>설치 명령 실행 | 왼쪽과 같음 | 왼쪽과 같음 |
| **설치된 판 확인** | `agy plugin list` | `claude plugin list` | `codex plugin list` |
| **완전히 지우기** | `agy plugin uninstall node-pg-defense` | `claude plugin uninstall node-pg-defense@node-pg-defense-local`<br>`claude plugin marketplace remove node-pg-defense-local` | `codex plugin remove node-pg-defense@node-pg-defense-local`<br>`codex plugin marketplace remove node-pg-defense-local` |
| **등록한 폴더를 지워 버렸을 때** | 그대로 남음. 홈 폴더에 복사해 둔 것을 씀 | 플러그인을 불러오지 못함 | `codex plugin list`가 오류로 끝남 |

- 올린 뒤에는 열려 있던 호스트를 닫고 다시 여세요. Claude Code는 다시 시작해야 적용된다고 화면에 알립니다.
- Claude Code와 Codex는 설치한 뒤에도 등록한 폴더를 찾습니다. 그 폴더를 지우거나 옮기지 마세요. 이미 지웠다면 온전한 플러그인 폴더에서 설치 명령을 다시 실행하면 됩니다. 새 폴더로 올린 뒤에는 이전 폴더를 지워도 됩니다.
- ZIP으로 받은 폴더에서는 `git checkout`을 쓸 수 없습니다. 새 판을 새 폴더에 풀고 두 번째 줄을 따르세요.
- 받은 파일이 진짜 릴리스인지는 [릴리스 파일과 서명 확인](release-signing.md)에 따라 설치하기 전에 확인합니다.

설치가 끝나면 목록에 이렇게 나옵니다.

```text
agy      - node-pg-defense (enabled, 0.35.1)
claude   Version: 0.35.1   Read from: <폴더>   Status: √ enabled
codex    node-pg-defense@node-pg-defense-local  installed, enabled  0.35.1  <폴더>
```

## 이전 판으로 돌아가기

이전 판의 폴더에서 설치 명령을 실행합니다. v0.31.0까지의 설치기에는 `--no-apply`가 없고, Codex에 등록된 다른 폴더를 바꾸지도 못합니다. 이런 판으로 돌아가거나 설치기 없이 등록하려면 호스트 명령을 직접 실행하세요. 앱의 코드는 고치지 않습니다.

```sh
# Antigravity CLI
agy plugin install "<폴더>"

# Claude Code
claude plugin marketplace add "<폴더>"
claude plugin install node-pg-defense@node-pg-defense-local
claude plugin update node-pg-defense@node-pg-defense-local

# Codex. 첫 줄은 다른 폴더가 등록돼 있을 때만 필요합니다.
codex plugin marketplace remove node-pg-defense-local
codex plugin marketplace add "<폴더>"
codex plugin add node-pg-defense@node-pg-defense-local
```

Claude Code에서 `claude plugin update` 줄을 빼면 `claude plugin list`에는 새로 등록한 판이 나와도 `claude plugin list --json`의 `version`에는 이전 번호가 남습니다. v0.31.0까지의 설치기로 올렸을 때도 그렇습니다.

## 중간에 멈췄을 때

설치기는 어디에서 멈췄는지, 호스트에 지금 무엇이 등록돼 있는지, 이어서 실행할 명령이 무엇인지 화면에 적습니다. 적힌 명령을 위에서부터 실행하세요. 다른 플러그인과 다른 마켓플레이스의 등록은 바꾸지 않습니다. 아래는 Codex에서 볼 수 있는 말입니다.

| 화면에 나온 말 | 지금 상태 | 할 일 |
| --- | --- | --- |
| `Nothing was changed.` | 바뀐 것이 없음 | 함께 적힌 이유를 봅니다. 플러그인 폴더의 파일이 빠졌거나 깨졌다면 새로 받아 풉니다. |
| `The earlier registration was put back.` | 이전 판이 그대로 등록돼 있음 | 새 폴더를 새로 받아 다시 실행합니다. |
| `The folder is registered, but the plugin was not installed from it` | 새 폴더만 등록돼 있음 | 적힌 `codex plugin add` 명령을 실행합니다. 또 실패하면 폴더를 새로 받아 다시 설치합니다. |
| `Codex could not say what it has registered` | 확인하지 못함 | 다른 마켓플레이스의 폴더가 없어지면 이렇게 나옵니다. 오류에 적힌 이름을 `codex plugin marketplace remove <이름>`으로 지우거나 그 폴더를 되살린 뒤 다시 실행합니다. |
| `already added from a different source; remove it before adding this source` | 이전 판이 그대로 남아 있음 | v0.31.0까지의 설치기를 새 폴더에서 실행하면 나옵니다. v0.32.0 이상의 설치기를 쓰거나 위의 Codex 명령 세 줄을 실행합니다. |

### 앱의 코드를 고치다가 멈췄을 때

설치기가 `Plugin registered. Application update did not complete`라고 하면 플러그인 등록은 끝났고 앱을 고치다가 멈춘 것입니다. `apply`와 `restore`를 직접 실행했을 때도 아래를 따르면 됩니다.

실행 중에 강제로 끝나면 앱의 `.node-pg-defense/writer.lock` 파일이 남습니다. 그러면 다음 `apply`와 `restore`는 `Another apply or restore is running in this project, or an earlier one was stopped.`라고 알리고 아무것도 바꾸지 않습니다. 이어지는 글에 멈춘 명령, 프로세스 번호, 컴퓨터 이름이 나옵니다.

1. 그 컴퓨터에서 그 번호의 `node` 프로세스가 아직 도는지 봅니다. Windows에서는 `tasklist /FI "PID eq <번호>"`, macOS와 Linux에서는 `ps -p <번호>`입니다. 돌고 있으면 끝날 때까지 기다립니다. 그 뒤에 `writer.lock`이 없어졌으면 그 실행이 스스로 끝까지 마친 것이니 아래 순서는 필요 없습니다. 그것이 `restore`였다면 다시 실행하지 마세요. 그 앞에 끝난 수정까지 되돌려집니다.
2. 끝났는데 `writer.lock`이 남아 있으면 그 파일만 지웁니다. 같은 폴더에 되돌릴 때 쓰는 원본이 있으니 폴더를 지우지 마세요.
3. 멈춘 명령을 다시 실행합니다. 어느 명령이었는지는 `names apply`나 `names restore`로 나옵니다. 이름이 나오지 않으면 v0.31.0 이하가 남긴 파일이거나 실행이 시작하자마자 멈춘 것이니, 그때 실행했던 명령을 고르세요.
   - **`apply`가 멈췄을 때**: `apply`를 다시 실행합니다. `An unfinished change set needs restore`가 나오면 `restore`를 한 번 실행하고 `apply`를 다시 실행합니다. 이 말이 없을 때 `restore`를 실행하면 전에 제대로 끝난 수정이 되돌려집니다. v0.34.0 이하의 `apply`가 멈췄다면 새 판의 `apply`는 이 말 없이 나머지를 고칩니다. 그대로 쓸 거면 더 할 일이 없고, 멈춘 `apply`를 되돌리는 명령은 보고서 끝에 나옵니다.
   - **`restore`가 멈췄을 때**: 오류 글에 `That change set is already restored`가 있었으면 이미 다 되돌린 것이니 더 실행하지 않습니다. 없었으면 `restore`를 다시 실행합니다. v0.31.0 이하의 `restore`가 멈췄을 때는 이 말이 나오지 않으니, 코드가 이미 원래대로인지 먼저 보고 그렇다면 다시 실행하지 않습니다.
4. `Restored`가 나온 뒤에는 `restore`를 또 실행하지 마세요. 그 앞에 끝난 수정까지 되돌려집니다.

| 화면에 나온 말 | 지금 상태 | 할 일 |
| --- | --- | --- |
| `The edits before it were taken back, so no file is changed.` | 고친 파일이 없음 | 괄호 안의 이유를 없애고 `apply`를 다시 실행합니다. |
| `Its edits could not all be taken back` | 일부 파일이 고쳐진 채 남음 | 적힌 파일의 문제를 풀고 `restore`를 실행합니다. |
| `2 of 3 file(s) have their original text. Run restore again.` | 일부 파일만 되돌아옴 | 괄호 안의 이유를 없애고 `restore`를 다시 실행합니다. 대개는 그 파일을 열어 둔 프로그램을 닫으면 됩니다. |
| `missing or renamed` | 되돌린 파일이 없음 | 파일을 원래 이름으로 돌려놓거나 함께 적힌 `.bak` 파일을 원래 자리에 복사한 뒤 `restore`를 다시 실행합니다. 일부러 지우거나 이름을 바꾼 파일이면 그 뒤에 다시 하면 됩니다. |
| `Invalid recovery journal` 또는 `Invalid change set in journal` | 이번 실행이 바꾼 파일은 없음. 적힌 폴더의 기록이 깨짐 | 적힌 폴더 하나만 `.node-pg-defense/` 밖으로 옮겨 보관합니다. 그러면 `apply`를 다시 실행할 수 있습니다. 그 폴더의 수정을 되돌리려던 것이면 `restore`를 다시 실행하지 말고, 폴더 안의 `.bak` 파일(고치기 전 원본)과 지금 코드를 견줘 손으로 되돌립니다. `restore`를 실행하면 남은 것 가운데 마지막으로 끝난 수정이 되돌려집니다. |
| `Nothing shows that change set … was made in this folder` | 바뀐 파일이 없음 | v0.34.0 이하로 이 폴더에서 `apply`를 직접 실행했다면 함께 적힌 명령(`--own-history`가 붙은 `restore`)을 실행합니다. 프로젝트와 함께 받은 기록이면 실행하지 않습니다. |
| `Change sets in .node-pg-defense/ that apply and restore leave alone` | 적힌 기록은 쓰지 않음. 나머지는 그대로 진행됨 | 남에게 받은 기록이면 그대로 두거나 적힌 폴더를 지웁니다. v0.34.0 이하에서 멈춘 내 `apply`의 기록이면, 고친 것을 그대로 쓸 때는 할 일이 없습니다. 되돌릴 때는 함께 적힌 명령을 실행합니다. 이번에 같은 파일에서 고친 것도 함께 되돌아가니, 필요하면 `apply`를 다시 실행합니다. 다른 디스크로 옮기거나 복사한 내 프로젝트의 기록이면 적힌 폴더의 `.bak` 파일(고치기 전 원본)과 지금 코드를 견줘 손으로 되돌립니다. |
| `edited after apply` | 되돌린 파일이 없음 | 나중에 고친 내용을 따로 보관하고 파일에서 뺀 뒤 `restore`를 다시 실행합니다. 그다음 그 내용을 다시 넣습니다. |

## 지운 뒤에 남는 것

- **앱**: 고친 코드와 `.node-pg-defense/` 폴더는 그대로입니다. 고친 코드를 되돌리려면 플러그인 폴더를 지우기 전에 `restore`를 실행하세요. `.node-pg-defense/`를 지우면 `restore`로 되돌릴 수 없습니다. 이때는 앱의 Git 기록으로 되돌립니다.
- **Claude Code**: `~/.claude/plugins/cache/node-pg-defense-local` 아래에 `.orphaned_at` 파일이 붙은 복사본이 남습니다. Claude Code의 설정 파일 `.claude.json`에도 `declinedPlugins` 목록에 플러그인 이름이 남습니다.
- **Codex**: `~/.codex/plugins/cache/node-pg-defense-local` 빈 폴더가 남습니다.
- **Antigravity CLI**: 남은 파일을 찾지 못했습니다.
- 내려받은 플러그인 폴더는 직접 지웁니다.

## GitHub 주소로 등록하기

Claude Code와 Codex는 폴더를 따로 받지 않고 저장소 주소와 태그로 등록할 수도 있습니다. 앱의 코드는 고치지 않습니다. 이 방법은 [릴리스 서명](release-signing.md)을 확인하지 않습니다. 확인하려면 폴더에 받아서 확인한 뒤 그 폴더로 설치하세요. Antigravity CLI에서는 이 방법을 시험하지 않았습니다.

```sh
# Claude Code
claude plugin marketplace add Technoetic/node-pg-defense@v<버전>
claude plugin install node-pg-defense@node-pg-defense-local

# Codex
codex plugin marketplace add Technoetic/node-pg-defense --ref v<버전>
codex plugin add node-pg-defense@node-pg-defense-local
```

- 다른 판으로 바꿀 때는 등록을 먼저 지웁니다. `claude plugin marketplace remove node-pg-defense-local` 또는 `codex plugin marketplace remove node-pg-defense-local`을 실행하고 위 두 줄을 다시 실행하세요. 지우지 않고 다른 태그를 더하면 두 호스트 모두 거절합니다.
- `--ref`로 태그를 고정한 Codex 등록은 `codex plugin marketplace upgrade`로 올라가지 않습니다. 성공했다고 나와도 같은 태그를 다시 받을 뿐입니다.
- `@v<버전>`이나 `--ref v<버전>`을 빼면 릴리스가 아니라 그때의 `main` 브랜치를 받습니다.
- 이렇게 등록한 뒤 폴더에서 설치기를 실행하면 Claude Code는 그 폴더로 바뀝니다. Codex에서는 아무것도 바꾸지 않고 필요한 명령을 보여 줍니다.

세 CLI에서 설치, 올리기, 되돌리기를 한 번에 시험하는 방법은 [실제 CLI에 설치한 플러그인 검증](host-verification.md)에 있습니다.
