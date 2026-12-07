pipeline {
    agent none

    triggers {
        // Devel build at 3am UTC (matches GitHub Actions devel.yml)
        // Devel image rebuild at 4am UTC (matches docker.yml build-devel job schedule)
        cron('0 3 * * *\n0 4 * * *')
    }

    environment {
        PROJECT_NAME = 'casreg'
        PROJECT_ORG = 'webappsgo'
        DOCKER_MEM = '6g'
        DOCKER_CPUS = '2'
        DOCKER_CPU_SHARES = '256'
        DOCKER_TIMEOUT = '3600'
        INTERNAL_NAME = 'casreg'
        // Configure the same shared absolute TMPDIR on every Jenkins agent; fallback is the agent HOME/.local/tmp.
        PROJECT_TMP_DIR = "${env.TMPDIR ?: env.HOME + '/.local/tmp'}/${PROJECT_ORG}/${INTERNAL_NAME}"
        BINDIR = "${PROJECT_TMP_DIR}/go/bin"
        RELDIR = "${PROJECT_TMP_DIR}/go/release"
        ARCHIVE_DIR = ".ci-tmp/${BUILD_TAG}/${PROJECT_ORG}/${INTERNAL_NAME}/release"
        // Jenkins Go caches use the canonical project temporary directory shared by agents.
        GO_CACHE = "${PROJECT_TMP_DIR}/go/mod"
        GO_BUILD = "${PROJECT_TMP_DIR}/go/build"

        // =========================================================================
        // GIT PROVIDER CONFIGURATION
        // Uncomment ONE block below based on your git hosting platform
        // =========================================================================

        // ----- GITHUB (default) -----
        GIT_FQDN = 'github.com'
        // Bind this credential only inside publishing stages.
        TOKEN_CREDENTIAL_ID = 'github-token'
        REGISTRY = "ghcr.io/${PROJECT_ORG}/${INTERNAL_NAME}"

        // ----- GITEA / FORGEJO (self-hosted) -----
        // GIT_FQDN = 'git.example.com'  // Your Gitea/Forgejo domain
        // TOKEN_CREDENTIAL_ID = 'gitea-token'  // Jenkins credentials ID
        // REGISTRY = "${GIT_FQDN}/${PROJECT_ORG}/${INTERNAL_NAME}"

        // ----- GITLAB (gitlab.com or self-hosted) -----
        // GIT_FQDN = 'gitlab.com'  // or your self-hosted GitLab domain
        // TOKEN_CREDENTIAL_ID = 'gitlab-token'  // Jenkins credentials ID
        // REGISTRY = "registry.${GIT_FQDN}/${PROJECT_ORG}/${INTERNAL_NAME}"

        // ----- DOCKER HUB -----
        // GIT_FQDN = 'github.com'  // Git provider (separate from registry)
        // TOKEN_CREDENTIAL_ID = 'dockerhub-token'
        // REGISTRY = "docker.io/${PROJECT_ORG}/${INTERNAL_NAME}"

        // =========================================================================
    }

    stages {
        stage('Setup') {
            agent { label 'amd64' }
            steps {
                script {
                    // Determine build type and version
                    if ((env.TAG_NAME ?: '') ==~ /^\d{14}-beta$/) {
                        // Beta build (tag YYYYMMDDHHMMSS-beta) - matches beta.yml
                        env.BUILD_TYPE = 'beta'
                        env.VERSION = env.TAG_NAME
                    } else if (env.TAG_NAME) {
                        // Release build (tag push) - matches release.yml
                        env.BUILD_TYPE = 'release'
                        env.VERSION = env.TAG_NAME.replaceFirst('^v', '')
                    } else if (env.BRANCH_NAME == 'main') {
                        // Devel build - matches devel.yml
                        // Devel identity is the commit, not a timestamp - the devel
                        // release is a single rolling release, not a versioned tag
                        env.BUILD_TYPE = 'devel'
                        env.VERSION = sh(script: 'git rev-parse --short=7 HEAD', returnStdout: true).trim()
                    } else {
                        // Pull request and temporary branch builds validate without publishing.
                        env.BUILD_TYPE = 'ci'
                        env.VERSION = sh(script: 'git rev-parse --short=7 HEAD', returnStdout: true).trim()
                    }
                    env.COMMIT_ID = sh(script: 'git rev-parse --short=7 HEAD', returnStdout: true).trim()
                    env.BUILD_EPOCH = sh(script: 'date -u +%s', returnStdout: true).trim()
                    env.BUILD_DATE = sh(script: "date -u -d @${env.BUILD_EPOCH} +\"%Y-%m-%dT%H:%M:%SZ\"", returnStdout: true).trim()
                    def fullHistoryCauses = currentBuild.getBuildCauses('hudson.triggers.TimerTrigger$TimerTriggerCause') + currentBuild.getBuildCauses('hudson.model.Cause$UserIdCause')
                    env.SECRET_SCAN_FULL_HISTORY = fullHistoryCauses ? 'true' : 'false'
                    // OFFICIAL_SITE (optional): site.txt wins; otherwise use Jenkins credentials or leave empty
                    // Never guess or assume - must be explicitly defined by user
                    env.OFFICIAL_SITE = sh(script: '[ -f site.txt ] && cat site.txt || echo "${OFFICIAL_SITE:-}"', returnStdout: true).trim()
                    env.LDFLAGS = "-s -w -X 'main.Version=${env.VERSION}' -X 'main.CommitID=${env.COMMIT_ID}' -X 'main.BuildEpoch=${env.BUILD_EPOCH}' -X 'main.OfficialSite=${env.OFFICIAL_SITE}'"
                    env.HAS_CLI = sh(script: '[ -d src/client ] && echo true || echo false', returnStdout: true).trim()
                    env.HAS_AGENT = sh(script: '[ -d src/agent ] && echo true || echo false', returnStdout: true).trim()
                }
                sh 'mkdir -p ${BINDIR} ${RELDIR} ${GO_CACHE} ${GO_BUILD}'
                echo "Build type: ${BUILD_TYPE}, Version: ${VERSION}"
            }
        }

        stage('Verify API snapshots') {
            agent { label 'amd64' }
            steps {
                sh '''
                    timeout -k 30 ${DOCKER_TIMEOUT} docker run --rm --no-healthcheck \
                        --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                        -v ${WORKSPACE}:/app -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                        -e PROJECT_TMP_DIR=${PROJECT_TMP_DIR} \
                        -w /app casjaysdev/go:latest bash ./tests/check_api_snapshot.sh
                '''
            }
        }

        stage('Build Server') {
            parallel {
                // Linux
                stage('Linux AMD64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            timeout -k 30 ${DOCKER_TIMEOUT} docker run --rm --no-healthcheck --memory=${DOCKER_MEM} --cpus=${DOCKER_CPUS} --cpu-shares=${DOCKER_CPU_SHARES} \
                                --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                                -v ${WORKSPACE}:/app -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                                -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                                -v ${GO_BUILD}:/usr/local/share/go/cache \
                                -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                                -e GOCACHE=/usr/local/share/go/cache \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=linux \
                                -e GOARCH=amd64 \
                                casjaysdev/go:latest \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-linux-amd64 ./src
                        '''
                    }
                }
                stage('Linux ARM64') {
                    agent { label 'arm64' }
                    steps {
                        sh '''
                            timeout -k 30 ${DOCKER_TIMEOUT} docker run --rm --no-healthcheck --memory=${DOCKER_MEM} --cpus=${DOCKER_CPUS} --cpu-shares=${DOCKER_CPU_SHARES} \
                                --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                                -v ${WORKSPACE}:/app -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                                -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                                -v ${GO_BUILD}:/usr/local/share/go/cache \
                                -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                                -e GOCACHE=/usr/local/share/go/cache \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=linux \
                                -e GOARCH=arm64 \
                                casjaysdev/go:latest \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-linux-arm64 ./src
                        '''
                    }
                }
                // Darwin (macOS)
                stage('Darwin AMD64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            timeout -k 30 ${DOCKER_TIMEOUT} docker run --rm --no-healthcheck --memory=${DOCKER_MEM} --cpus=${DOCKER_CPUS} --cpu-shares=${DOCKER_CPU_SHARES} \
                                --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                                -v ${WORKSPACE}:/app -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                                -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                                -v ${GO_BUILD}:/usr/local/share/go/cache \
                                -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                                -e GOCACHE=/usr/local/share/go/cache \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=darwin \
                                -e GOARCH=amd64 \
                                casjaysdev/go:latest \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-darwin-amd64 ./src
                        '''
                    }
                }
                stage('Darwin ARM64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            timeout -k 30 ${DOCKER_TIMEOUT} docker run --rm --no-healthcheck --memory=${DOCKER_MEM} --cpus=${DOCKER_CPUS} --cpu-shares=${DOCKER_CPU_SHARES} \
                                --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                                -v ${WORKSPACE}:/app -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                                -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                                -v ${GO_BUILD}:/usr/local/share/go/cache \
                                -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                                -e GOCACHE=/usr/local/share/go/cache \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=darwin \
                                -e GOARCH=arm64 \
                                casjaysdev/go:latest \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-darwin-arm64 ./src
                        '''
                    }
                }
                // Windows
                stage('Windows AMD64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            timeout -k 30 ${DOCKER_TIMEOUT} docker run --rm --no-healthcheck --memory=${DOCKER_MEM} --cpus=${DOCKER_CPUS} --cpu-shares=${DOCKER_CPU_SHARES} \
                                --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                                -v ${WORKSPACE}:/app -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                                -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                                -v ${GO_BUILD}:/usr/local/share/go/cache \
                                -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                                -e GOCACHE=/usr/local/share/go/cache \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=windows \
                                -e GOARCH=amd64 \
                                casjaysdev/go:latest \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-windows-amd64.exe ./src
                        '''
                    }
                }
                stage('Windows ARM64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            timeout -k 30 ${DOCKER_TIMEOUT} docker run --rm --no-healthcheck --memory=${DOCKER_MEM} --cpus=${DOCKER_CPUS} --cpu-shares=${DOCKER_CPU_SHARES} \
                                --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                                -v ${WORKSPACE}:/app -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                                -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                                -v ${GO_BUILD}:/usr/local/share/go/cache \
                                -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                                -e GOCACHE=/usr/local/share/go/cache \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=windows \
                                -e GOARCH=arm64 \
                                casjaysdev/go:latest \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-windows-arm64.exe ./src
                        '''
                    }
                }
                // FreeBSD
                stage('FreeBSD AMD64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            timeout -k 30 ${DOCKER_TIMEOUT} docker run --rm --no-healthcheck --memory=${DOCKER_MEM} --cpus=${DOCKER_CPUS} --cpu-shares=${DOCKER_CPU_SHARES} \
                                --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                                -v ${WORKSPACE}:/app -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                                -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                                -v ${GO_BUILD}:/usr/local/share/go/cache \
                                -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                                -e GOCACHE=/usr/local/share/go/cache \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=freebsd \
                                -e GOARCH=amd64 \
                                casjaysdev/go:latest \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-freebsd-amd64 ./src
                        '''
                    }
                }
                stage('FreeBSD ARM64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            timeout -k 30 ${DOCKER_TIMEOUT} docker run --rm --no-healthcheck --memory=${DOCKER_MEM} --cpus=${DOCKER_CPUS} --cpu-shares=${DOCKER_CPU_SHARES} \
                                --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                                -v ${WORKSPACE}:/app -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                                -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                                -v ${GO_BUILD}:/usr/local/share/go/cache \
                                -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                                -e GOCACHE=/usr/local/share/go/cache \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=freebsd \
                                -e GOARCH=arm64 \
                                casjaysdev/go:latest \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-freebsd-arm64 ./src
                        '''
                    }
                }
            }
        }

        // CLI builds - only if src/client/ exists (matches GitHub Actions)
        stage('Build CLI') {
            when {
                expression { env.HAS_CLI == 'true' }
            }
            parallel {
                stage('CLI Linux AMD64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            timeout -k 30 ${DOCKER_TIMEOUT} docker run --rm --no-healthcheck --memory=${DOCKER_MEM} --cpus=${DOCKER_CPUS} --cpu-shares=${DOCKER_CPU_SHARES} \
                                --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                                -v ${WORKSPACE}:/app -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                                -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                                -v ${GO_BUILD}:/usr/local/share/go/cache \
                                -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                                -e GOCACHE=/usr/local/share/go/cache \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=linux \
                                -e GOARCH=amd64 \
                                casjaysdev/go:latest \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-cli-linux-amd64 ./src/client
                        '''
                    }
                }
                stage('CLI Linux ARM64') {
                    agent { label 'arm64' }
                    steps {
                        sh '''
                            timeout -k 30 ${DOCKER_TIMEOUT} docker run --rm --no-healthcheck --memory=${DOCKER_MEM} --cpus=${DOCKER_CPUS} --cpu-shares=${DOCKER_CPU_SHARES} \
                                --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                                -v ${WORKSPACE}:/app -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                                -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                                -v ${GO_BUILD}:/usr/local/share/go/cache \
                                -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                                -e GOCACHE=/usr/local/share/go/cache \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=linux \
                                -e GOARCH=arm64 \
                                casjaysdev/go:latest \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-cli-linux-arm64 ./src/client
                        '''
                    }
                }
                stage('CLI Darwin AMD64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            timeout -k 30 ${DOCKER_TIMEOUT} docker run --rm --no-healthcheck --memory=${DOCKER_MEM} --cpus=${DOCKER_CPUS} --cpu-shares=${DOCKER_CPU_SHARES} \
                                --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                                -v ${WORKSPACE}:/app -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                                -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                                -v ${GO_BUILD}:/usr/local/share/go/cache \
                                -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                                -e GOCACHE=/usr/local/share/go/cache \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=darwin \
                                -e GOARCH=amd64 \
                                casjaysdev/go:latest \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-cli-darwin-amd64 ./src/client
                        '''
                    }
                }
                stage('CLI Darwin ARM64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            timeout -k 30 ${DOCKER_TIMEOUT} docker run --rm --no-healthcheck --memory=${DOCKER_MEM} --cpus=${DOCKER_CPUS} --cpu-shares=${DOCKER_CPU_SHARES} \
                                --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                                -v ${WORKSPACE}:/app -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                                -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                                -v ${GO_BUILD}:/usr/local/share/go/cache \
                                -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                                -e GOCACHE=/usr/local/share/go/cache \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=darwin \
                                -e GOARCH=arm64 \
                                casjaysdev/go:latest \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-cli-darwin-arm64 ./src/client
                        '''
                    }
                }
                stage('CLI Windows AMD64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            timeout -k 30 ${DOCKER_TIMEOUT} docker run --rm --no-healthcheck --memory=${DOCKER_MEM} --cpus=${DOCKER_CPUS} --cpu-shares=${DOCKER_CPU_SHARES} \
                                --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                                -v ${WORKSPACE}:/app -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                                -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                                -v ${GO_BUILD}:/usr/local/share/go/cache \
                                -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                                -e GOCACHE=/usr/local/share/go/cache \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=windows \
                                -e GOARCH=amd64 \
                                casjaysdev/go:latest \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-cli-windows-amd64.exe ./src/client
                        '''
                    }
                }
                stage('CLI Windows ARM64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            timeout -k 30 ${DOCKER_TIMEOUT} docker run --rm --no-healthcheck --memory=${DOCKER_MEM} --cpus=${DOCKER_CPUS} --cpu-shares=${DOCKER_CPU_SHARES} \
                                --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                                -v ${WORKSPACE}:/app -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                                -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                                -v ${GO_BUILD}:/usr/local/share/go/cache \
                                -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                                -e GOCACHE=/usr/local/share/go/cache \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=windows \
                                -e GOARCH=arm64 \
                                casjaysdev/go:latest \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-cli-windows-arm64.exe ./src/client
                        '''
                    }
                }
                stage('CLI FreeBSD AMD64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            timeout -k 30 ${DOCKER_TIMEOUT} docker run --rm --no-healthcheck --memory=${DOCKER_MEM} --cpus=${DOCKER_CPUS} --cpu-shares=${DOCKER_CPU_SHARES} \
                                --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                                -v ${WORKSPACE}:/app -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                                -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                                -v ${GO_BUILD}:/usr/local/share/go/cache \
                                -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                                -e GOCACHE=/usr/local/share/go/cache \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=freebsd \
                                -e GOARCH=amd64 \
                                casjaysdev/go:latest \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-cli-freebsd-amd64 ./src/client
                        '''
                    }
                }
                stage('CLI FreeBSD ARM64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            timeout -k 30 ${DOCKER_TIMEOUT} docker run --rm --no-healthcheck --memory=${DOCKER_MEM} --cpus=${DOCKER_CPUS} --cpu-shares=${DOCKER_CPU_SHARES} \
                                --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                                -v ${WORKSPACE}:/app -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                                -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                                -v ${GO_BUILD}:/usr/local/share/go/cache \
                                -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                                -e GOCACHE=/usr/local/share/go/cache \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=freebsd \
                                -e GOARCH=arm64 \
                                casjaysdev/go:latest \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-cli-freebsd-arm64 ./src/client
                        '''
                    }
                }
            }
        }

        // Agent builds - only if src/agent/ exists (matches GitHub Actions)
        stage('Build Agent') {
            when {
                expression { env.HAS_AGENT == 'true' }
            }
            parallel {
                stage('Agent Linux AMD64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            timeout -k 30 ${DOCKER_TIMEOUT} docker run --rm --no-healthcheck --memory=${DOCKER_MEM} --cpus=${DOCKER_CPUS} --cpu-shares=${DOCKER_CPU_SHARES} \
                                --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                                -v ${WORKSPACE}:/app -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                                -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                                -v ${GO_BUILD}:/usr/local/share/go/cache \
                                -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                                -e GOCACHE=/usr/local/share/go/cache \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=linux \
                                -e GOARCH=amd64 \
                                casjaysdev/go:latest \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-agent-linux-amd64 ./src/agent
                        '''
                    }
                }
                stage('Agent Linux ARM64') {
                    agent { label 'arm64' }
                    steps {
                        sh '''
                            timeout -k 30 ${DOCKER_TIMEOUT} docker run --rm --no-healthcheck --memory=${DOCKER_MEM} --cpus=${DOCKER_CPUS} --cpu-shares=${DOCKER_CPU_SHARES} \
                                --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                                -v ${WORKSPACE}:/app -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                                -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                                -v ${GO_BUILD}:/usr/local/share/go/cache \
                                -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                                -e GOCACHE=/usr/local/share/go/cache \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=linux \
                                -e GOARCH=arm64 \
                                casjaysdev/go:latest \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-agent-linux-arm64 ./src/agent
                        '''
                    }
                }
                stage('Agent Darwin AMD64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            timeout -k 30 ${DOCKER_TIMEOUT} docker run --rm --no-healthcheck --memory=${DOCKER_MEM} --cpus=${DOCKER_CPUS} --cpu-shares=${DOCKER_CPU_SHARES} \
                                --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                                -v ${WORKSPACE}:/app -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                                -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                                -v ${GO_BUILD}:/usr/local/share/go/cache \
                                -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                                -e GOCACHE=/usr/local/share/go/cache \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=darwin \
                                -e GOARCH=amd64 \
                                casjaysdev/go:latest \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-agent-darwin-amd64 ./src/agent
                        '''
                    }
                }
                stage('Agent Darwin ARM64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            timeout -k 30 ${DOCKER_TIMEOUT} docker run --rm --no-healthcheck --memory=${DOCKER_MEM} --cpus=${DOCKER_CPUS} --cpu-shares=${DOCKER_CPU_SHARES} \
                                --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                                -v ${WORKSPACE}:/app -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                                -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                                -v ${GO_BUILD}:/usr/local/share/go/cache \
                                -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                                -e GOCACHE=/usr/local/share/go/cache \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=darwin \
                                -e GOARCH=arm64 \
                                casjaysdev/go:latest \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-agent-darwin-arm64 ./src/agent
                        '''
                    }
                }
                stage('Agent Windows AMD64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            timeout -k 30 ${DOCKER_TIMEOUT} docker run --rm --no-healthcheck --memory=${DOCKER_MEM} --cpus=${DOCKER_CPUS} --cpu-shares=${DOCKER_CPU_SHARES} \
                                --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                                -v ${WORKSPACE}:/app -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                                -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                                -v ${GO_BUILD}:/usr/local/share/go/cache \
                                -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                                -e GOCACHE=/usr/local/share/go/cache \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=windows \
                                -e GOARCH=amd64 \
                                casjaysdev/go:latest \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-agent-windows-amd64.exe ./src/agent
                        '''
                    }
                }
                stage('Agent Windows ARM64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            timeout -k 30 ${DOCKER_TIMEOUT} docker run --rm --no-healthcheck --memory=${DOCKER_MEM} --cpus=${DOCKER_CPUS} --cpu-shares=${DOCKER_CPU_SHARES} \
                                --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                                -v ${WORKSPACE}:/app -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                                -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                                -v ${GO_BUILD}:/usr/local/share/go/cache \
                                -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                                -e GOCACHE=/usr/local/share/go/cache \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=windows \
                                -e GOARCH=arm64 \
                                casjaysdev/go:latest \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-agent-windows-arm64.exe ./src/agent
                        '''
                    }
                }
                stage('Agent FreeBSD AMD64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            timeout -k 30 ${DOCKER_TIMEOUT} docker run --rm --no-healthcheck --memory=${DOCKER_MEM} --cpus=${DOCKER_CPUS} --cpu-shares=${DOCKER_CPU_SHARES} \
                                --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                                -v ${WORKSPACE}:/app -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                                -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                                -v ${GO_BUILD}:/usr/local/share/go/cache \
                                -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                                -e GOCACHE=/usr/local/share/go/cache \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=freebsd \
                                -e GOARCH=amd64 \
                                casjaysdev/go:latest \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-agent-freebsd-amd64 ./src/agent
                        '''
                    }
                }
                stage('Agent FreeBSD ARM64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            timeout -k 30 ${DOCKER_TIMEOUT} docker run --rm --no-healthcheck --memory=${DOCKER_MEM} --cpus=${DOCKER_CPUS} --cpu-shares=${DOCKER_CPU_SHARES} \
                                --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                                -v ${WORKSPACE}:/app -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                                -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                                -v ${GO_BUILD}:/usr/local/share/go/cache \
                                -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                                -e GOCACHE=/usr/local/share/go/cache \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=freebsd \
                                -e GOARCH=arm64 \
                                casjaysdev/go:latest \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-agent-freebsd-arm64 ./src/agent
                        '''
                    }
                }
            }
        }

        // Optional GUI client: separate dynamically linked artifact, Linux/macOS/Windows only, never BSD
        stage('Build GUI client') {
            when { expression { fileExists('src/client/gui') } }
            agent { label 'amd64' }
            steps {
                sh '''
                    for t in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do
                        os=${t%/*}; arch=${t#*/}; ext=""; [ "$os" = windows ] && ext=".exe"
                        timeout -k 30 ${DOCKER_TIMEOUT} docker run --rm --no-healthcheck --memory=${DOCKER_MEM} --cpus=${DOCKER_CPUS} --cpu-shares=${DOCKER_CPU_SHARES} \
                            --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                            -v ${WORKSPACE}:/app -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} -v ${GO_CACHE}:/usr/local/share/go/pkg/mod -v ${GO_BUILD}:/usr/local/share/go/cache -w /app -e CGO_ENABLED=0 -e GOOS=$os -e GOARCH=$arch casjaysdev/go:latest \
                            go build -buildvcs=false -trimpath -tags gui -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-cli-gui-${os}-${arch}${ext} ./src/client
                    done
                '''
            }
        }

        stage('Lint') {
            agent { label 'amd64' }
            steps {
                sh '''
                    timeout -k 30 ${DOCKER_TIMEOUT} docker run --rm --no-healthcheck --memory=${DOCKER_MEM} --cpus=${DOCKER_CPUS} --cpu-shares=${DOCKER_CPU_SHARES} \
                        --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                        -v ${WORKSPACE}:/app -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                        -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                        -v ${GO_BUILD}:/usr/local/share/go/cache \
                                -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                                -e GOCACHE=/usr/local/share/go/cache \
                        -w /app \
                        casjaysdev/go:latest \
                        sh -c 'go vet ./... && staticcheck ./... && golangci-lint run ./...'
                '''
            }
        }

        stage('Test') {
            agent { label 'amd64' }
            steps {
                sh '''
                    timeout -k 30 ${DOCKER_TIMEOUT} docker run --rm --no-healthcheck --memory=${DOCKER_MEM} --cpus=${DOCKER_CPUS} --cpu-shares=${DOCKER_CPU_SHARES} \
                        --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                        -v ${WORKSPACE}:/app -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                        -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                        -v ${GO_BUILD}:/usr/local/share/go/cache \
                                -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                                -e GOCACHE=/usr/local/share/go/cache \
                        -w /app \
                        casjaysdev/go:latest \
                        go test -v -cover ./...
                '''
                // Coverage gate, the same 60% as the other providers: the profile goes to a temp dir, never into the workspace
                sh '''
                    mkdir -p "${PROJECT_TMP_DIR}/runs"
                    COVDIR=$(mktemp -d "${PROJECT_TMP_DIR}/runs/${INTERNAL_NAME}-XXXXXX")
                    trap 'rm -r -- "$COVDIR"' EXIT
                    timeout -k 30 ${DOCKER_TIMEOUT} docker run --rm --no-healthcheck --memory=${DOCKER_MEM} --cpus=${DOCKER_CPUS} --cpu-shares=${DOCKER_CPU_SHARES} \
                        --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                        -v ${WORKSPACE}:/app -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} -v ${COVDIR}:/cov -v ${GO_CACHE}:/usr/local/share/go/pkg/mod -v ${GO_BUILD}:/usr/local/share/go/cache -w /app casjaysdev/go:latest sh -c 'mkdir -p /cov/data && TMPDIR=/cov go test -cover ./... -args -test.gocoverdir=/cov/data && go tool covdata textfmt -i=/cov/data -o=/cov/coverage.out'
                    PCT=$(timeout -k 30 ${DOCKER_TIMEOUT} docker run --rm --no-healthcheck --memory=${DOCKER_MEM} --cpus=${DOCKER_CPUS} --cpu-shares=${DOCKER_CPU_SHARES} \
                        --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                        -v ${WORKSPACE}:/app -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} -v ${COVDIR}:/cov \
                        -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                        -v ${GO_BUILD}:/usr/local/share/go/cache \
                                -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                                -e GOCACHE=/usr/local/share/go/cache \
                        -w /app casjaysdev/go:latest \
                        go tool cover -func=/cov/coverage.out | awk '/^total:/ {gsub("%","",$3); print int($3)}')
                    [ "$PCT" -ge 60 ] || { echo "coverage ${PCT}% < 60%"; exit 1; }
                '''
            }
        }

        // Security - matches the ci.yml security jobs (secret scan, workflow policy, vulnerability scan, image scan)
        stage('Security') {
            parallel {
                stage('Secret scan') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            if [ "${SECRET_SCAN_FULL_HISTORY:-false}" = "true" ] || [ -z "${GIT_PREVIOUS_COMMIT:-}" ] || ! git cat-file -e "${GIT_PREVIOUS_COMMIT}^{commit}" 2>/dev/null; then
                                trufflehog_args="--results=verified"
                            else
                                trufflehog_args="--since-commit HEAD~1 --results=verified,unknown"
                            fi
                            timeout -k 30 ${DOCKER_TIMEOUT} docker run --rm --no-healthcheck --memory=${DOCKER_MEM} --cpus=${DOCKER_CPUS} --cpu-shares=${DOCKER_CPU_SHARES} \
                                --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                                -v ${WORKSPACE}:/repo -w /repo trufflesecurity/trufflehog@sha256:9c7a8325d43a4af2960d3f21d61a08981d8a1bf0542e007efa2e47097e386452 \
                                git file://. $trufflehog_args --exclude-paths=.github/trufflehog-exclude.txt --fail
                        '''
                    }
                }
                stage('Workflow policy') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            bad=$(grep -RnE '^[[:space:]]*uses:' .github/ .gitea/ .forgejo/ 2>/dev/null | grep -vE '@[0-9a-f]{40}([[:space:]]|$)' || true)
                            if [ -n "$bad" ]; then echo "unpinned actions found:"; echo "$bad"; exit 1; fi
                            bad=$(grep -nE 'docker run.*(trufflesecurity|aquasec|registry.gitlab.com|docker\.io/)' Jenkinsfile | grep -v '@sha256:' || true)
                            if [ -n "$bad" ]; then echo "unpinned Jenkins container images found:"; echo "$bad"; exit 1; fi
                            bad=$(grep -nE '^[[:space:]]*(-[[:space:]]*)?(image:|name:)[[:space:]]*[^[:space:]]+:[^[:space:]]+' .gitlab-ci.yml | grep -v '@sha256:' | grep -v 'casjaysdev/go:latest' || true)
                            if [ -n "$bad" ]; then echo "unpinned GitLab CI images found:"; echo "$bad"; exit 1; fi
                            if grep -nE 'pull_request_target' Jenkinsfile; then
                                echo "ERROR: Jenkinsfile must not use pull_request_target." >&2
                                exit 1
                            fi
                            bad=$(grep -nE 'docker/build-push-action@' .github/workflows/*.yml .gitea/workflows/*.yml .forgejo/workflows/*.yml | cut -d: -f1 | sort -u)
                            while IFS= read -r workflow; do
                                [ -n "$workflow" ] || continue
                                if grep -A20 -n 'docker/build-push-action@' "$workflow" | grep -q 'provenance:[[:space:]]*false'; then
                                    continue
                                fi
                                echo "ERROR: docker/build-push-action in $workflow must set provenance: false." >&2
                                exit 1
                            done <<EOF
$bad
EOF
                        '''
                    }
                }
                stage('Vulnerability scan') {
                    when { expression { fileExists('go.sum') } }
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            timeout -k 30 ${DOCKER_TIMEOUT} docker run --rm --no-healthcheck --memory=${DOCKER_MEM} --cpus=${DOCKER_CPUS} --cpu-shares=${DOCKER_CPU_SHARES} \
                                --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                                -v ${WORKSPACE}:/app -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                                -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                                -v ${GO_BUILD}:/usr/local/share/go/cache \
                                -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                                -e GOCACHE=/usr/local/share/go/cache \
                                -w /app \
                                casjaysdev/go:latest \
                                govulncheck ./...
                        '''
                    }
                }
                stage('Image scan') {
                    when { expression { fileExists('docker/Dockerfile') } }
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            docker build -t local/scan-target:ci -f docker/Dockerfile .
                            IMAGE_ALREADY_BUILT=1 PROJECT_NAME="${PROJECT_NAME}" ./tests/docker_image_packages.sh local/scan-target:ci
                            timeout -k 30 ${DOCKER_TIMEOUT} docker run --rm --no-healthcheck --memory=${DOCKER_MEM} --cpus=${DOCKER_CPUS} --cpu-shares=${DOCKER_CPU_SHARES} \
                                --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                                -v /var/run/docker.sock:/var/run/docker.sock aquasec/trivy@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb \
                                image --exit-code 1 --severity CRITICAL,HIGH local/scan-target:ci
                        '''
                    }
                    post {
                        always {
                            sh 'docker rmi local/scan-target:ci || true'
                        }
                    }
                }
            }
        }

        // Stable Release - matches release.yml (tag push only)
        stage('Release: Stable') {
            agent { label 'amd64' }
            when {
                expression { env.BUILD_TYPE == 'release' }
            }
            steps {
                sh '''
                    echo "${VERSION}" > ${RELDIR}/version.txt

                    for f in ${BINDIR}/${PROJECT_NAME}-*; do
                        [ -f "$f" ] || continue
                        cp "$f" ${RELDIR}/
                    done

                    tar --exclude='.git' --exclude='.github' --exclude='.gitea' \
                        --exclude='.forgejo' --exclude='.ci-tmp' \
                        --exclude='*.tar.gz' \
                        -czf ${RELDIR}/${PROJECT_NAME}-${VERSION}-source.tar.gz .
                '''
                sh '''
                    timeout -k 30 ${DOCKER_TIMEOUT} docker run --rm --no-healthcheck --memory=${DOCKER_MEM} --cpus=${DOCKER_CPUS} --cpu-shares=${DOCKER_CPU_SHARES} \
                        --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                        -v ${WORKSPACE}:/app -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                        -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                        -v ${GO_BUILD}:/usr/local/share/go/cache \
                        -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                        -e GOCACHE=/usr/local/share/go/cache \
                        -w /app \
                        casjaysdev/go:latest \
                        cyclonedx-gomod mod -json -output ${RELDIR}/${PROJECT_NAME}-sbom.cdx.json
                '''
                sh '''
                    cd ${RELDIR}
                    FILES="$(ls)"
                    sha256sum $FILES > sha256.txt
                    sha512sum $FILES > sha512.txt
                '''
                sh 'mkdir -p "${ARCHIVE_DIR}" && cp -a "${RELDIR}/." "${ARCHIVE_DIR}/"'
                archiveArtifacts artifacts: "${ARCHIVE_DIR}/*", fingerprint: true
            }
        }

        // Beta Release - matches beta.yml (*-beta tag only)
        stage('Release: Beta') {
            agent { label 'amd64' }
            when {
                expression { env.BUILD_TYPE == 'beta' }
            }
            steps {
                sh '''
                    echo "${VERSION}" > ${RELDIR}/version.txt

                    for f in ${BINDIR}/${PROJECT_NAME}-*; do
                        [ -f "$f" ] || continue
                        cp "$f" ${RELDIR}/
                    done

                    tar --exclude='.git' --exclude='.github' --exclude='.gitea' \
                        --exclude='.forgejo' --exclude='.ci-tmp' \
                        --exclude='*.tar.gz' \
                        -czf ${RELDIR}/${PROJECT_NAME}-${VERSION}-source.tar.gz .
                '''
                sh '''
                    timeout -k 30 ${DOCKER_TIMEOUT} docker run --rm --no-healthcheck --memory=${DOCKER_MEM} --cpus=${DOCKER_CPUS} --cpu-shares=${DOCKER_CPU_SHARES} \
                        --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                        -v ${WORKSPACE}:/app -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                        -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                        -v ${GO_BUILD}:/usr/local/share/go/cache \
                        -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                        -e GOCACHE=/usr/local/share/go/cache \
                        -w /app \
                        casjaysdev/go:latest \
                        cyclonedx-gomod mod -json -output ${RELDIR}/${PROJECT_NAME}-sbom.cdx.json
                '''
                sh '''
                    cd ${RELDIR}
                    FILES="$(ls)"
                    sha256sum $FILES > sha256.txt
                    sha512sum $FILES > sha512.txt
                '''
                sh 'mkdir -p "${ARCHIVE_DIR}" && cp -a "${RELDIR}/." "${ARCHIVE_DIR}/"'
                archiveArtifacts artifacts: "${ARCHIVE_DIR}/*", fingerprint: true
            }
        }

        // Devel Release - matches devel.yml (main + scheduled)
        stage('Release: Devel') {
            agent { label 'amd64' }
            when {
                expression { env.BUILD_TYPE == 'devel' }
            }
            steps {
                sh '''
                    echo "${VERSION}" > ${RELDIR}/version.txt

                    for f in ${BINDIR}/${PROJECT_NAME}-*; do
                        [ -f "$f" ] || continue
                        cp "$f" ${RELDIR}/
                    done

                    tar --exclude='.git' --exclude='.github' --exclude='.gitea' \
                        --exclude='.forgejo' --exclude='.ci-tmp' \
                        --exclude='*.tar.gz' \
                        -czf ${RELDIR}/${PROJECT_NAME}-${VERSION}-source.tar.gz .
                '''
                sh '''
                    timeout -k 30 ${DOCKER_TIMEOUT} docker run --rm --no-healthcheck --memory=${DOCKER_MEM} --cpus=${DOCKER_CPUS} --cpu-shares=${DOCKER_CPU_SHARES} \
                        --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                        -v ${WORKSPACE}:/app -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                        -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                        -v ${GO_BUILD}:/usr/local/share/go/cache \
                        -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                        -e GOCACHE=/usr/local/share/go/cache \
                        -w /app \
                        casjaysdev/go:latest \
                        cyclonedx-gomod mod -json -output ${RELDIR}/${PROJECT_NAME}-sbom.cdx.json
                '''
                sh '''
                    cd ${RELDIR}
                    FILES="$(ls)"
                    sha256sum $FILES > sha256.txt
                    sha512sum $FILES > sha512.txt
                '''
                sh 'mkdir -p "${ARCHIVE_DIR}" && cp -a "${RELDIR}/." "${ARCHIVE_DIR}/"'
                archiveArtifacts artifacts: "${ARCHIVE_DIR}/*", fingerprint: true
            }
        }

        // Docker - matches docker.yml (eligible code-changing pushes to main, version tags and *-beta tags; documentation-only pushes are skipped)
        stage('Docker') {
            agent { label 'amd64' }
            when {
                anyOf {
                    branch 'main'
                    buildingTag()
                }
            }
            steps {
                script {
                    def tags = "-t ${REGISTRY}:${COMMIT_ID}"

                    if (env.BUILD_TYPE == 'release') {
                        // Release tag - version, latest, YYMM
                        def yymm = new Date().format('yyMM')
                        tags += " -t ${REGISTRY}:${VERSION}"
                        tags += " -t ${REGISTRY}:latest"
                        tags += " -t ${REGISTRY}:${yymm}"
                    } else if (env.BUILD_TYPE == 'beta') {
                        // *-beta tag - beta
                        tags += " -t ${REGISTRY}:beta"
                    }
                    // An eligible code-changing push to main - {commit_id} only (no :devel tag — see Docker Devel stage)

                    // Login to container registry
                    // Works with: ghcr.io, registry.gitlab.com, gitea/forgejo, docker.io
                    withCredentials([string(credentialsId: env.TOKEN_CREDENTIAL_ID, variable: 'GIT_TOKEN')]) {
                        sh """
                            echo "\${GIT_TOKEN}" | docker login ${REGISTRY.split('/')[0]} -u ${PROJECT_ORG} --password-stdin
                        """
                    }

                    // Build multi-arch with OCI labels and manifest annotations
                    sh """
                        docker buildx create --name multiarch-builder --use 2>/dev/null || docker buildx use multiarch-builder
                        docker buildx build \
                            -f docker/Dockerfile \
                            --platform linux/amd64,linux/arm64 \
                            --build-arg VERSION="${VERSION}" \
                            --build-arg COMMIT_ID="${COMMIT_ID}" \
                            --build-arg BUILD_DATE="${BUILD_DATE}" \
                            --build-arg BUILD_EPOCH="${BUILD_EPOCH}" \
                            --build-arg OFFICIAL_SITE="${OFFICIAL_SITE}" \
                            --label "org.opencontainers.image.vendor=${PROJECT_ORG}" \
                            --label "org.opencontainers.image.authors=${PROJECT_ORG}" \
                            --label "org.opencontainers.image.title=${PROJECT_NAME}" \
                            --label "org.opencontainers.image.base.name=${PROJECT_NAME}" \
                            --label "org.opencontainers.image.description=${PROJECT_NAME} - standard image (alpine)" \
                            --label "org.opencontainers.image.licenses=MIT" \
                            --label "maintainer=${PROJECT_ORG}" \
                            --label "org.opencontainers.image.schema-version=${VERSION}" \
                            --label "org.opencontainers.image.vcs-type=Git" \
                            --label "com.github.containers.toolbox=false" \
                            --label "org.opencontainers.image.version=${VERSION}" \
                            --label "org.opencontainers.image.created=${BUILD_DATE}" \
                            --label "org.opencontainers.image.revision=${COMMIT_ID}" \
                            --label "org.opencontainers.image.url=https://${GIT_FQDN}/${PROJECT_ORG}/${INTERNAL_NAME}" \
                            --label "org.opencontainers.image.source=https://${GIT_FQDN}/${PROJECT_ORG}/${INTERNAL_NAME}" \
                            --label "org.opencontainers.image.documentation=https://${GIT_FQDN}/${PROJECT_ORG}/${INTERNAL_NAME}" \
                            --annotation "manifest:org.opencontainers.image.vendor=${PROJECT_ORG}" \
                            --annotation "manifest:org.opencontainers.image.authors=${PROJECT_ORG}" \
                            --annotation "manifest:org.opencontainers.image.title=${PROJECT_NAME}" \
                            --annotation "manifest:org.opencontainers.image.base.name=${PROJECT_NAME}" \
                            --annotation "manifest:org.opencontainers.image.description=${PROJECT_NAME} - standard image (alpine)" \
                            --annotation "manifest:org.opencontainers.image.licenses=MIT" \
                            --annotation "manifest:maintainer=${PROJECT_ORG}" \
                            --annotation "manifest:org.opencontainers.image.schema-version=${VERSION}" \
                            --annotation "manifest:org.opencontainers.image.vcs-type=Git" \
                            --annotation "manifest:com.github.containers.toolbox=false" \
                            --annotation "manifest:org.opencontainers.image.version=${VERSION}" \
                            --annotation "manifest:org.opencontainers.image.created=${BUILD_DATE}" \
                            --annotation "manifest:org.opencontainers.image.revision=${COMMIT_ID}" \
                            --annotation "manifest:org.opencontainers.image.url=https://${GIT_FQDN}/${PROJECT_ORG}/${INTERNAL_NAME}" \
                            --annotation "manifest:org.opencontainers.image.source=https://${GIT_FQDN}/${PROJECT_ORG}/${INTERNAL_NAME}" \
                            --annotation "manifest:org.opencontainers.image.documentation=https://${GIT_FQDN}/${PROJECT_ORG}/${INTERNAL_NAME}" \
                            ${tags} \
                            --push \
                            .
                    """
                    sh "./tests/docker_image_packages.sh ${REGISTRY}:${COMMIT_ID}"
                }
            }
        }

        // Docker All-in-One - matches docker.yml build-aio (eligible code-changing pushes to main, version tags and *-beta tags; documentation-only pushes are skipped)
        // AIO uses same repo with -aio tag suffix: {repo}:{tag}-aio
        stage('Docker AIO') {
            agent { label 'amd64' }
            when {
                anyOf {
                    branch 'main'
                    buildingTag()
                }
            }
            steps {
                script {
                    def tags = "-t ${REGISTRY}:${COMMIT_ID}-aio"

                    if (env.BUILD_TYPE == 'release') {
                        // Release tag - version, latest, YYMM
                        def yymm = new Date().format('yyMM')
                        tags += " -t ${REGISTRY}:${VERSION}-aio"
                        tags += " -t ${REGISTRY}:latest-aio"
                        tags += " -t ${REGISTRY}:${yymm}-aio"
                    } else if (env.BUILD_TYPE == 'beta') {
                        // *-beta tag - beta-aio
                        tags += " -t ${REGISTRY}:beta-aio"
                    }
                    // All other branches - {commit_id}-aio only (no :devel-aio tag — Dockerfile.dev.aio does not exist)

                    // Login to container registry
                    withCredentials([string(credentialsId: env.TOKEN_CREDENTIAL_ID, variable: 'GIT_TOKEN')]) {
                        sh """
                            echo "\${GIT_TOKEN}" | docker login ${REGISTRY.split('/')[0]} -u ${PROJECT_ORG} --password-stdin
                        """
                    }

                    // Build multi-arch all-in-one with OCI labels and manifest annotations
                    sh """
                        docker buildx create --name multiarch-builder --use 2>/dev/null || docker buildx use multiarch-builder
                        docker buildx build \
                            -f docker/Dockerfile.aio \
                            --platform linux/amd64,linux/arm64 \
                            --build-arg VERSION="${VERSION}" \
                            --build-arg COMMIT_ID="${COMMIT_ID}" \
                            --build-arg BUILD_DATE="${BUILD_DATE}" \
                            --build-arg BUILD_EPOCH="${BUILD_EPOCH}" \
                            --build-arg OFFICIAL_SITE="${OFFICIAL_SITE}" \
                            --label "org.opencontainers.image.vendor=${PROJECT_ORG}" \
                            --label "org.opencontainers.image.authors=${PROJECT_ORG}" \
                            --label "org.opencontainers.image.title=${PROJECT_NAME}-aio" \
                            --label "org.opencontainers.image.base.name=${PROJECT_NAME}" \
                            --label "org.opencontainers.image.description=${PROJECT_NAME} - all-in-one (debian + postgresql + valkey + tor)" \
                            --label "org.opencontainers.image.licenses=MIT" \
                            --label "maintainer=${PROJECT_ORG}" \
                            --label "org.opencontainers.image.schema-version=${VERSION}" \
                            --label "org.opencontainers.image.vcs-type=Git" \
                            --label "com.github.containers.toolbox=false" \
                            --label "org.opencontainers.image.version=${VERSION}" \
                            --label "org.opencontainers.image.created=${BUILD_DATE}" \
                            --label "org.opencontainers.image.revision=${COMMIT_ID}" \
                            --label "org.opencontainers.image.url=https://${GIT_FQDN}/${PROJECT_ORG}/${INTERNAL_NAME}" \
                            --label "org.opencontainers.image.source=https://${GIT_FQDN}/${PROJECT_ORG}/${INTERNAL_NAME}" \
                            --label "org.opencontainers.image.documentation=https://${GIT_FQDN}/${PROJECT_ORG}/${INTERNAL_NAME}" \
                            --annotation "manifest:org.opencontainers.image.vendor=${PROJECT_ORG}" \
                            --annotation "manifest:org.opencontainers.image.authors=${PROJECT_ORG}" \
                            --annotation "manifest:org.opencontainers.image.title=${PROJECT_NAME}-aio" \
                            --annotation "manifest:org.opencontainers.image.base.name=${PROJECT_NAME}" \
                            --annotation "manifest:org.opencontainers.image.description=${PROJECT_NAME} - all-in-one (debian + postgresql + valkey + tor)" \
                            --annotation "manifest:org.opencontainers.image.licenses=MIT" \
                            --annotation "manifest:maintainer=${PROJECT_ORG}" \
                            --annotation "manifest:org.opencontainers.image.schema-version=${VERSION}" \
                            --annotation "manifest:org.opencontainers.image.vcs-type=Git" \
                            --annotation "manifest:com.github.containers.toolbox=false" \
                            --annotation "manifest:org.opencontainers.image.version=${VERSION}" \
                            --annotation "manifest:org.opencontainers.image.created=${BUILD_DATE}" \
                            --annotation "manifest:org.opencontainers.image.revision=${COMMIT_ID}" \
                            --annotation "manifest:org.opencontainers.image.url=https://${GIT_FQDN}/${PROJECT_ORG}/${INTERNAL_NAME}" \
                            --annotation "manifest:org.opencontainers.image.source=https://${GIT_FQDN}/${PROJECT_ORG}/${INTERNAL_NAME}" \
                            --annotation "manifest:org.opencontainers.image.documentation=https://${GIT_FQDN}/${PROJECT_ORG}/${INTERNAL_NAME}" \
                            ${tags} \
                            --push \
                            .
                    """
                    sh "./tests/docker_image_packages.sh ${REGISTRY}:${COMMIT_ID}-aio"
                }
            }
        }

        // Docker Devel - matches docker.yml build-devel job (eligible code-changing push to main + daily 4am cron, never tags)
        // Guarded by branch 'main': it runs for eligible code-changing pushes and the scheduled main builds (3am and 4am); markdown-only commits are skipped by the SCM Skip plugin
        // Dedicated stage, never folded into Docker/Docker AIO — no :devel-aio (Dockerfile.dev.aio does not exist)
        stage('Docker Devel') {
            agent { label 'amd64' }
            when {
                branch 'main'
            }
            steps {
                script {
                    // Login to container registry
                    withCredentials([string(credentialsId: env.TOKEN_CREDENTIAL_ID, variable: 'GIT_TOKEN')]) {
                        sh """
                            echo "\${GIT_TOKEN}" | docker login ${REGISTRY.split('/')[0]} -u ${PROJECT_ORG} --password-stdin
                        """
                    }

                    // Build multi-arch devel image with OCI labels and manifest annotations
                    sh """
                        docker buildx create --name multiarch-builder --use 2>/dev/null || docker buildx use multiarch-builder
                        docker buildx build \
                            -f docker/Dockerfile.dev \
                            --platform linux/amd64,linux/arm64 \
                            --build-arg VERSION="${COMMIT_ID}" \
                            --build-arg COMMIT_ID="${COMMIT_ID}" \
                            --build-arg BUILD_DATE="${BUILD_DATE}" \
                            --build-arg BUILD_EPOCH="${BUILD_EPOCH}" \
                            --build-arg OFFICIAL_SITE="${OFFICIAL_SITE}" \
                            --label "org.opencontainers.image.vendor=${PROJECT_ORG}" \
                            --label "org.opencontainers.image.authors=${PROJECT_ORG}" \
                            --label "org.opencontainers.image.title=${PROJECT_NAME}-devel" \
                            --label "org.opencontainers.image.base.name=${PROJECT_NAME}" \
                            --label "org.opencontainers.image.description=${PROJECT_NAME} - development image (alpine, debug mode)" \
                            --label "org.opencontainers.image.licenses=MIT" \
                            --label "maintainer=${PROJECT_ORG}" \
                            --label "org.opencontainers.image.schema-version=${COMMIT_ID}" \
                            --label "org.opencontainers.image.vcs-type=Git" \
                            --label "com.github.containers.toolbox=false" \
                            --label "org.opencontainers.image.version=${COMMIT_ID}" \
                            --label "org.opencontainers.image.created=${BUILD_DATE}" \
                            --label "org.opencontainers.image.revision=${COMMIT_ID}" \
                            --label "org.opencontainers.image.url=https://${GIT_FQDN}/${PROJECT_ORG}/${INTERNAL_NAME}" \
                            --label "org.opencontainers.image.source=https://${GIT_FQDN}/${PROJECT_ORG}/${INTERNAL_NAME}" \
                            --label "org.opencontainers.image.documentation=https://${GIT_FQDN}/${PROJECT_ORG}/${INTERNAL_NAME}" \
                            --annotation "manifest:org.opencontainers.image.vendor=${PROJECT_ORG}" \
                            --annotation "manifest:org.opencontainers.image.authors=${PROJECT_ORG}" \
                            --annotation "manifest:org.opencontainers.image.title=${PROJECT_NAME}-devel" \
                            --annotation "manifest:org.opencontainers.image.base.name=${PROJECT_NAME}" \
                            --annotation "manifest:org.opencontainers.image.description=${PROJECT_NAME} - development image (alpine, debug mode)" \
                            --annotation "manifest:org.opencontainers.image.licenses=MIT" \
                            --annotation "manifest:maintainer=${PROJECT_ORG}" \
                            --annotation "manifest:org.opencontainers.image.schema-version=${COMMIT_ID}" \
                            --annotation "manifest:org.opencontainers.image.vcs-type=Git" \
                            --annotation "manifest:com.github.containers.toolbox=false" \
                            --annotation "manifest:org.opencontainers.image.version=${COMMIT_ID}" \
                            --annotation "manifest:org.opencontainers.image.created=${BUILD_DATE}" \
                            --annotation "manifest:org.opencontainers.image.revision=${COMMIT_ID}" \
                            --annotation "manifest:org.opencontainers.image.url=https://${GIT_FQDN}/${PROJECT_ORG}/${INTERNAL_NAME}" \
                            --annotation "manifest:org.opencontainers.image.source=https://${GIT_FQDN}/${PROJECT_ORG}/${INTERNAL_NAME}" \
                            --annotation "manifest:org.opencontainers.image.documentation=https://${GIT_FQDN}/${PROJECT_ORG}/${INTERNAL_NAME}" \
                            -t ${REGISTRY}:devel \
                            --push \
                            .
                    """
                    sh "./tests/docker_image_packages.sh ${REGISTRY}:devel"
                }
            }
        }
    }

    post {
        always {
            // Removes the run-scoped .ci-tmp artifact staging after archiveArtifacts.
            cleanWs()
        }
    }
}
