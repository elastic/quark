// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Elastic NV

//go:build linux && (amd64 || arm64)

package quark

import (
	"fmt"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestOCISnapshots(t *testing.T) {
	queue := newTestQueue()
	t.Cleanup(func() {
		if queue.quarkQueue != nil {
			queue.Close()
		}
	})

	wantPod := PodInfo{UID: "pod", Name: "test-pod", NS: "test-ns", Phase: "Running"}
	pod, err := queue.CreatePod("pod", "test-pod", "test-ns", "Running")
	require.NoError(t, err)
	require.Equal(t, wantPod, pod)
	container, err := queue.CreateContainer("container", "pod", "test-container", "test-image")
	require.NoError(t, err)
	wantContainer := ContainerInfo{
		ContainerID: "container", Runtime: "unknown", Name: "test-container", Image: "test-image",
		ImageName: "test-image", ImageFullName: "docker.io/library/test-image", ImageTag: "latest",
		Pod: &wantPod,
	}
	require.Equal(t, wantContainer, container)

	savedPod, ok := queue.LookupPod("pod")
	require.True(t, ok)
	savedContainer, ok := queue.LookupContainer("container")
	require.True(t, ok)
	changed, ok := queue.LookupContainer("container")
	require.True(t, ok)
	changed.Pod.Name = "changed"
	current, ok := queue.LookupContainer("container")
	require.True(t, ok)
	require.Equal(t, wantContainer, current)

	require.NoError(t, queue.RemovePod("pod"))
	require.NoError(t, queue.RemovePod("pod"), "repeated removal must succeed")
	_, ok = queue.GetEvent()
	require.False(t, ok)
	_, ok = queue.LookupPod("pod")
	require.True(t, ok, "pod must remain during the grace period")

	expireTestGrace(queue)
	_, ok = queue.GetEvent()
	require.False(t, ok)
	_, ok = queue.LookupPod("pod")
	require.False(t, ok)
	_, ok = queue.LookupContainer("container")
	require.False(t, ok)
	require.ErrorIs(t, queue.RemovePod("pod"), syscall.ESRCH)
	require.ErrorIs(t, queue.RemoveContainer("container"), syscall.ESRCH)
	queue.GetEvent()

	require.Equal(t, wantPod, pod)
	require.Equal(t, wantPod, savedPod)
	require.Equal(t, wantContainer, container)
	require.Equal(t, wantContainer, savedContainer)

	// Close also frees objects that were not scheduled for collection.
	livePod, err := queue.CreatePod("live-pod", "live", "ns", "Running")
	require.NoError(t, err)
	liveContainer, err := queue.CreateContainer("live-container", "live-pod", "live", "image")
	require.NoError(t, err)
	queue.Close()
	require.Equal(t, PodInfo{UID: "live-pod", Name: "live", NS: "ns", Phase: "Running"}, livePod)
	require.Equal(t, "live-container", liveContainer.ContainerID)
	require.Equal(t, livePod, *liveContainer.Pod)
	require.Equal(t, wantContainer, savedContainer)
}

func TestOCIRemoveByID(t *testing.T) {
	queue := newTestQueue()
	defer queue.Close()

	container, err := queue.CreateContainer("container", "", "", "")
	require.NoError(t, err)
	require.Equal(t, ContainerInfo{ContainerID: "container", Runtime: "unknown"}, container)
	duplicate, err := queue.CreateContainer("container", "", "new", "image")
	require.ErrorIs(t, err, syscall.EEXIST)
	require.Equal(t, ContainerInfo{}, duplicate)
	prefixed, err := queue.CreateContainer("containerd://x", "", "", "")
	require.NoError(t, err)
	require.Equal(t, ContainerInfo{ContainerID: "x", Runtime: "containerd"}, prefixed)
	missing, err := queue.CreateContainer("missing", "absent-pod", "", "")
	require.ErrorIs(t, err, syscall.ESRCH)
	require.Equal(t, ContainerInfo{}, missing)

	require.ErrorIs(t, queue.RemovePod("absent"), syscall.ESRCH)
	require.ErrorIs(t, queue.RemoveContainer("absent"), syscall.ESRCH)
	require.NoError(t, queue.RemoveContainer("container"))
	require.NoError(t, queue.RemoveContainer("container"), "repeated removal must succeed")
	queue.GetEvent()
	_, ok := queue.LookupContainer("container")
	require.True(t, ok, "container must remain during the grace period")
	expireTestGrace(queue)
	queue.GetEvent()
	_, ok = queue.LookupContainer("container")
	require.False(t, ok)
	require.ErrorIs(t, queue.RemoveContainer("container"), syscall.ESRCH)
	queue.GetEvent()
	require.Equal(t, ContainerInfo{ContainerID: "container", Runtime: "unknown"}, container)

	// Removal by ID targets the current object, even if the ID was reused.
	replacement, err := queue.CreateContainer("container", "", "replacement", "image")
	require.NoError(t, err)
	require.NoError(t, queue.RemoveContainer("container"))
	queue.GetEvent()
	_, ok = queue.LookupContainer("container")
	require.False(t, ok)
	require.Equal(t, "replacement", replacement.Name)
}

// The image is parsed as the container runtimes do, an image that does not
// parse has no parts.
func TestOCIImageParts(t *testing.T) {
	queue := newTestQueue()
	defer queue.Close()

	hex := strings.Repeat("0123456789abcdef", 4)
	digest := "sha256:" + hex
	cases := []struct {
		image, name, fullName, tag string
	}{
		{"nginx", "nginx", "docker.io/library/nginx", "latest"},
		{"nginx:1.25", "nginx", "docker.io/library/nginx", "1.25"},
		{"registry.example:5000/team/app:v2", "app", "registry.example:5000/team/app", "v2"},
		{"[2001:db8::1]:5000/app:1", "app", "[2001:db8::1]:5000/app", "1"},
		{"nginx@" + digest, "nginx", "docker.io/library/nginx", "latest"},
		{"nginx:1.25@" + digest, "nginx", "docker.io/library/nginx", "1.25"},
		{digest, "sha256", "docker.io/library/sha256", hex},
		{"Nginx:1.25", "", "", ""},
		{"nginx@sha256:abc", "", "", ""},
		{"", "", "", ""},
	}
	for i, c := range cases {
		id := fmt.Sprintf("c%d", i)
		created, err := queue.CreateContainer(id, "", "", c.image)
		require.NoError(t, err)
		want := ContainerInfo{
			ContainerID: id, Runtime: "unknown", Image: c.image,
			ImageName: c.name, ImageFullName: c.fullName, ImageTag: c.tag,
		}
		require.Equal(t, want, created, c.image)
		found, ok := queue.LookupContainer(id)
		require.True(t, ok)
		require.Equal(t, want, found, c.image)
	}
}

// SetContainerImage replaces the image of one container of a pod and its
// parts. Rules match the new image, and still match the pod and the other
// container. An image that does not parse at creation has no parts either.
func TestOCISetImage(t *testing.T) {
	queue := newTestQueue()
	defer queue.Close()

	_, err := queue.CreatePod("pod", "web", "prod", "Running")
	require.NoError(t, err)
	_, err = queue.CreateContainer("a", "pod", "web", "nginx:1.25")
	require.NoError(t, err)
	_, err = queue.CreateContainer("b", "pod", "sidecar", "busybox:1.36")
	require.NoError(t, err)
	_, err = queue.CreateContainer("c", "pod", "init", "nginx@sha256:abc")
	require.NoError(t, err)
	require.ErrorIs(t, queue.SetContainerImage("absent", "nginx"), syscall.ESRCH)

	ruleset, err := rulesetFromText(
		"pass on container.image.name nginx\n" +
			"pass on container.image.full_name docker.io/library/*\n" +
			"pass on container.image.tag *\n" +
			"pass on container.image nginx@sha256:abc\n" +
			"pass on pod.namespace prod\n")
	require.NoError(t, err)
	defer freeRuleset(ruleset)

	// The number of the first rule that matches
	require.Equal(t, 0, matchTestContainer(queue, ruleset, "a"))
	require.Equal(t, 1, matchTestContainer(queue, ruleset, "b"))
	require.Equal(t, 3, matchTestContainer(queue, ruleset, "c"))
	require.NoError(t, queue.SetContainerImage("a", "nginx@sha256:abc"))
	a, ok := queue.LookupContainer("a")
	require.True(t, ok)
	require.Equal(t, "nginx@sha256:abc", a.Image)
	require.Empty(t, a.ImageName+a.ImageFullName+a.ImageTag)
	require.Equal(t, 3, matchTestContainer(queue, ruleset, "a"))
	require.Equal(t, 1, matchTestContainer(queue, ruleset, "b"))

	// Without the image, only the pod matches
	require.NoError(t, queue.SetContainerImage("a", ""))
	require.Equal(t, 4, matchTestContainer(queue, ruleset, "a"))
}
