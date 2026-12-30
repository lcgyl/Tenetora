package maintenance

import (
	"context"
	"errors"
	"path/filepath"
	"slices"

	"github.com/lcgyl/tenetora/internal/nativeinstall"
	"github.com/lcgyl/tenetora/internal/releasefetch"
)

var ErrPendingRuntimeRemoval = errors.New("finish the pending uninstall or purge before cleaning releases")

type ReleasePlan struct {
	Status    string   `json:"status"`
	Operation string   `json:"operation"`
	Home      string   `json:"home"`
	Current   string   `json:"current"`
	Keep      []string `json:"keep"`
	Remove    []string `json:"remove"`
}

func InspectReleases(ctx context.Context, home string) (ReleasePlan, error) {
	if err := requireNoPendingRuntimeRemoval(ctx, home); err != nil {
		return ReleasePlan{}, err
	}
	current, releases, err := nativeinstall.ReadReleaseInventory(ctx, home)
	if err != nil {
		return ReleasePlan{}, err
	}
	return planReleases(home, current, releases), nil
}

func requireNoPendingRuntimeRemoval(ctx context.Context, home string) error {
	operation, err := pendingRuntimeRemoval(ctx, home)
	if err != nil {
		return err
	}
	if operation != "" {
		return ErrPendingRuntimeRemoval
	}
	return nil
}

func planReleases(home, current string, releases []nativeinstall.StoredRelease) ReleasePlan {
	newest := map[string]string{}
	channels := map[string]string{}
	for _, release := range releases {
		version, err := releasefetch.ParseNativeVersion(release.Version)
		if err != nil {
			// An installed development build has no stable/preview order.
			continue
		}
		channel := version.Channel()
		channels[release.ID] = channel
		if newest[channel] == "" {
			newest[channel] = version.String()
			continue
		}
		if order, _ := releasefetch.CompareNativeVersions(version.String(), newest[channel]); order > 0 {
			newest[channel] = version.String()
		}
	}
	plan := ReleasePlan{Status: "planned", Operation: "cleanup", Home: home,
		Current: filepath.Join(home, "releases", current), Keep: []string{}, Remove: []string{}}
	for _, release := range releases {
		location := filepath.Join(home, "releases", release.ID)
		channel := channels[release.ID]
		order, _ := releasefetch.CompareNativeVersions(release.Version, newest[channel])
		if release.ID == current || channel == "" || order == 0 {
			plan.Keep = append(plan.Keep, location)
		} else {
			plan.Remove = append(plan.Remove, location)
		}
	}
	slices.Sort(plan.Keep)
	slices.Sort(plan.Remove)
	return plan
}
