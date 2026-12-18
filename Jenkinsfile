// Throwaway Kaniko build pod in the `jenkins` namespace.
// Pushes private container images to GitHub Container Registry (ghcr.io/raulnid/control).
// Requires k8s Secret `ghcr-push` in namespace `jenkins` (synced from OpenBao `infra/jenkins/github`).
pipeline {
  agent {
    kubernetes {
      yaml '''
apiVersion: v1
kind: Pod
spec:
  containers:
    - name: kaniko
      image: gcr.io/kaniko-project/executor:debug
      command:
        - /busybox/cat
      tty: true
      resources:
        requests:
          cpu: 500m
          memory: 1536Mi
        limits:
          memory: 4Gi
      volumeMounts:
        - name: ghcr-push
          mountPath: /kaniko/.docker
          readOnly: true
  volumes:
    - name: ghcr-push
      secret:
        secretName: ghcr-push
        items:
          - key: .dockerconfigjson
            path: config.json
'''
    }
  }

  options {
    disableConcurrentBuilds()
    buildDiscarder(logRotator(numToKeepStr: '10'))
    timeout(time: 30, unit: 'MINUTES')
  }

  environment {
    IMAGE_REPO = 'ghcr.io/raulnid/control'
  }

  stages {
    stage('Build & Push to GHCR') {
      steps {
        container(name: 'kaniko', shell: '/busybox/sh') {
          sh '''
            set -eu
            SHORT_SHA="$(echo "${GIT_COMMIT}" | cut -c1-8)"
            echo "Building ${IMAGE_REPO}:${SHORT_SHA} and ${IMAGE_REPO}:latest"

            /kaniko/executor \
              --context="dir://${WORKSPACE}" \
              --dockerfile="${WORKSPACE}/deploy/Dockerfile" \
              --destination="${IMAGE_REPO}:${SHORT_SHA}" \
              --destination="${IMAGE_REPO}:latest" \
              --cache=true \
              --cache-repo="${IMAGE_REPO}/cache" \
              --snapshot-mode=redo \
              --compressed-caching=false \
              --use-new-run \
              --label="org.opencontainers.image.source=https://github.com/raulnid/control" \
              --label="org.opencontainers.image.revision=${GIT_COMMIT}"
          '''
        }
      }
    }
  }
}
