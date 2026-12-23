# skill-guard

[한국어](#한국어) / [English](#english)

## 한국어

승인하지 않은 Claude Code 스킬의 실행을 막고, 막은 사유를 쉬운 말로 설명하는 훅입니다. 파일 하나로 동작하며 추가 패키지가 필요 없습니다.

### 주요 기능

- 처음 보는 스킬, 명령, 플러그인 스킬의 실행 차단
- 승인한 뒤 파일이 바뀌면 다시 차단
- 위험과 주의 항목마다 사유, 찾은 위치, 걸린 줄 표시
- Claude가 스킬을 부르다 막히면, 파일을 읽고 실제 문제인지 설명하도록 지시
- 승인은 사람이 터미널에서 "승인"을 직접 입력해야 완료

### 필요한 것

- Claude Code (`UserPromptExpansion` 훅과 `onFailure` 설정을 지원하는 최신 버전)
- Node.js (22 버전에서 테스트)

### 설치

1. [skill-guard.js](https://github.com/dika9394/skill-guard/blob/main/skill-guard.js) 페이지의 다운로드 버튼으로 파일을 받습니다. macOS와 Linux에서는 터미널에서 아래 명령으로 받을 수도 있습니다.

   ```
   curl -fsSLO https://raw.githubusercontent.com/dika9394/skill-guard/main/skill-guard.js
   ```

2. 파일이 있는 폴더에서 아래 명령을 실행합니다.

   ```
   node skill-guard.js install
   ```

3. Claude Code를 다시 시작합니다.

설치하면 `~/.claude/hooks/`에 파일이 복사되고 `~/.claude/settings.json`에 훅이 추가됩니다. 기존 설정은 같은 폴더에 백업됩니다. 새 버전으로 바꿀 때도 같은 명령을 쓰며, 승인 기록은 유지됩니다.

이미 쓰던 스킬도 처음에는 모두 승인 대기로 표시됩니다.

### 사용법

승인 대기 목록과 사유 보기:

```
node "$HOME/.claude/hooks/skill-guard.js" list
```

하나씩 확인하고 승인하기 (끝에 스킬 이름이나 경로를 붙이면 그 항목만 표시):

```
node "$HOME/.claude/hooks/skill-guard.js" approve
```

제거하기:

```
node "$HOME/.claude/hooks/skill-guard.js" uninstall
```

프로젝트 전용 스킬은 해당 프로젝트 폴더에서 실행해야 목록에 나옵니다.

### 결과 예시

```
[위험] 스킬 example (처음 보는 것)

  위험: 비밀 정보 접근과 외부 통신이 함께 있음
    사유: 비밀 정보를 읽는 기능과 밖으로 보내는 기능이 둘 다 있어서, 정보가 유출될 수 있는 구조예요.
    찾은 곳: SKILL.md:2 + a.sh:1

  주의: 비밀 설정 파일(.env) 접근
    사유: API 키나 비밀번호를 주로 저장하는 파일이에요.
    찾은 곳: SKILL.md:2
    걸린 줄: cat .env
```

### 검사 항목

**위험**

- 비밀 정보 접근과 외부 통신이 함께 있는 경우
- 인터넷에서 받은 코드를 바로 실행
- SSH 키, 브라우저 데이터, 공동인증서, 메신저 데이터 접근
- Claude 설정, 메모리, MCP 설정 변경
- 기존 지시를 무시하거나 사용자에게 숨기라는 문구, 보이지 않는 문자
- 보안 프로그램 종료, 권한 확인 끄기, 원격 조종 통로 열기
- 디스크 지우기, 홈 폴더 전체 삭제, 백업 삭제, 부팅 설정 변경
- 스마트홈 잠금 해제, 경보 해제, 난방 켜기

**주의**

- 외부 통신, API 키 언급, `.env` 접근
- 실행할 때 외부 지시문을 받아오는 동작
- 추가 설치, 버전을 고정하지 않은 설치, 설치 시 자동 실행 스크립트
- 파일 삭제, 프로그램 강제 종료, 서비스 중지, 관리자 권한 사용
- 숨은 주석, 난독화, 읽을 수 없는 바이너리
- `allowed-tools`, 자체 훅, 스킬을 부르는 순간 실행되는 명령

서로 다른 주의가 4가지 이상이면 "주의 여러 개 겹침"으로 강조합니다.

### 한계

- 패턴 검사이므로 우회할 수 있습니다. "의심 패턴 없음"은 안전하다는 보증이 아닙니다.
- 정상 스킬도 위험이나 주의로 표시될 수 있습니다.
- 플러그인에 포함된 훅과 MCP 서버는 승인 전에도 실행될 수 있습니다.
- 하위 폴더의 스킬이나 `--add-dir`로 추가한 폴더의 스킬처럼 찾지 못한 항목은 막지 않습니다.
- `.git`, `__pycache__` 안의 변경은 다시 차단하는 기준에서 제외됩니다.
- 승인된 스킬은 내용이 바뀌기 전까지 새 검사 기준으로 다시 검사하지 않습니다.
- 자동 테스트는 Linux에서 스크립트 단위로 진행했습니다. macOS와 Windows, 실제 Claude Code 대화 안에서의 동작은 설치 후 직접 확인해 주세요.

### 문의

오류나 잘못된 경고는 [Issues](https://github.com/dika9394/skill-guard/issues)에 남겨주세요. API 키나 비밀번호는 지우고 올려주세요.

## English

A Claude Code hook that blocks skills you have not approved and explains why each one was flagged. It is a single file with no extra packages.

The tool's output is currently in Korean.

### Features

- Blocks skills, commands and plugin skills it has not seen before
- Blocks them again if their files change after approval
- Shows the reason, location and matching line for each finding
- When Claude's own skill call is blocked, tells Claude to read the files and explain whether each finding is a real problem
- Requires a person to type `승인` ("approve") in a terminal

### Requirements

- A recent version of Claude Code that supports the `UserPromptExpansion` hook and the `onFailure` setting
- Node.js (tested on version 22)

### Install

1. Open [skill-guard.js](https://github.com/dika9394/skill-guard/blob/main/skill-guard.js) and use the download button. On macOS or Linux, you can also run this in a terminal:

   ```
   curl -fsSLO https://raw.githubusercontent.com/dika9394/skill-guard/main/skill-guard.js
   ```

2. Run this in the folder that contains the file:

   ```
   node skill-guard.js install
   ```

3. Restart Claude Code.

The installer copies the file to `~/.claude/hooks/` and adds the hooks to `~/.claude/settings.json`. It backs up your existing settings in the same folder. Run the same command to update. Your approvals are kept.

Skills you already use will also be listed as waiting for approval at first.

### Usage

List items waiting for approval, with reasons:

```
node "$HOME/.claude/hooks/skill-guard.js" list
```

Review and approve items one by one (add a skill name or path to review only that item):

```
node "$HOME/.claude/hooks/skill-guard.js" approve
```

At each prompt, type `승인` to approve or press Enter to skip.

Uninstall:

```
node "$HOME/.claude/hooks/skill-guard.js" uninstall
```

Run these commands inside a project folder to include that project's own skills.

### Reading the output

- `위험`: danger
- `주의`: caution
- `주의 여러 개 겹침`: four or more different cautions
- `의심 패턴 없음`: no suspicious pattern found
- `사유`: reason
- `찾은 곳`: location
- `걸린 줄`: matching line

### What it checks

**Danger**

- Access to secrets combined with network access
- Running code straight from the internet
- Access to SSH keys, browser data, Korean digital certificates (NPKI) or messenger data
- Changes to Claude settings, memory or MCP configuration
- Text telling Claude to ignore instructions or hide things from the user, and invisible characters
- Stopping security software, turning off permission checks or opening a reverse shell
- Erasing disks, deleting the home folder, deleting backups or changing boot settings
- Unlocking smart locks, disarming alarms or turning on heating

**Caution**

- Network access, mentions of API keys and access to `.env`
- Fetching outside instructions at run time
- Extra installs, unpinned versions and install scripts
- Deleting files, force-quitting programs, stopping services and using admin rights
- Hidden comments, obfuscated code and unreadable binaries
- `allowed-tools`, a skill's own hooks and commands that run as soon as the skill is called

### Limitations

- Checks are pattern-based and can be evaded. "No suspicious pattern found" does not mean a skill is safe.
- Legitimate skills can be flagged.
- Hooks and MCP servers bundled with a plugin may run before you approve the plugin.
- Skills it cannot locate are not blocked. This includes skills in subfolders and in folders added with `--add-dir`.
- Changes inside `.git` and `__pycache__` do not trigger a new block.
- Approved skills are not rechecked against new rules until their files change.
- Automated tests covered the script on Linux only. Please verify it yourself on macOS or Windows and inside a live Claude Code session.

### Feedback

Report bugs and false alarms in [Issues](https://github.com/dika9394/skill-guard/issues). Remove any API keys or passwords before posting.
