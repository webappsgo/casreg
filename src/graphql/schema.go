package graphql

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/graphql-go/graphql"
	"github.com/graphql-go/graphql/language/ast"
	"github.com/webappsgo/casreg/src/common/i18n"
)

const (
	MaxQueryBytes          = 16384
	MaxFields              = 100
	MaxDepth               = 12
	MaxIntrospectionFields = 500
	MaxIntrospectionDepth  = 20
	MaxDocumentFields      = 500
)

// Resolver receives only validated, public query arguments. The caller must
// bind it to anonymous-safe data accessors and must not forward credentials.
type Resolver func(context.Context, map[string]any) (any, error)

// APIError preserves the REST error contract for a GraphQL field backed by
// the same public read operation.
type APIError struct {
	Message string
	Code    string
	Status  int
}

func (e APIError) Error() string { return e.Message }

func (e APIError) Extensions() map[string]interface{} {
	return map[string]interface{}{"code": e.Code, "status": e.Status}
}

// Resolvers contains the public data reads exposed by the query-only schema.
type Resolvers map[string]Resolver

var publicFields = []struct {
	name        string
	description string
	args        graphql.FieldConfigArgument
}{
	{"apiRoot", "Public API discovery metadata.", nil},
	{"health", "Public service health and dependency status.", nil},
	{"about", "Public project information.", nil},
	{"privacy", "Public privacy information.", nil},
	{"terms", "Public terms of service.", nil},
	{"help", "Public usage and support information.", nil},
	{"dpo", "Public data protection contact information.", nil},
	{"apiV1SupportDocs", "The public support documentation index.", graphql.FieldConfigArgument{
		"category": &graphql.ArgumentConfig{Type: graphql.String},
		"q":        &graphql.ArgumentConfig{Type: graphql.String},
		"state":    &graphql.ArgumentConfig{Type: graphql.String},
	}},
	{"apiV1SupportDocsById", "A public support article by its identifier.", graphql.FieldConfigArgument{"id": &graphql.ArgumentConfig{Type: graphql.NewNonNull(graphql.String)}}},
	{"apiV1SupportChatStatus", "Public live chat availability.", nil},
	{"apiV1Search", "Search public registries and images.", graphql.FieldConfigArgument{
		"q":            &graphql.ArgumentConfig{Type: graphql.String},
		"type":         &graphql.ArgumentConfig{Type: graphql.String},
		"os":           &graphql.ArgumentConfig{Type: graphql.String},
		"architecture": &graphql.ArgumentConfig{Type: graphql.String},
		"page":         &graphql.ArgumentConfig{Type: graphql.Int},
		"perPage":      &graphql.ArgumentConfig{Type: graphql.Int},
	}},
	{"apiV1DiscoverySpotlight", "List ranked public image summaries.", graphql.FieldConfigArgument{
		"page":    &graphql.ArgumentConfig{Type: graphql.Int},
		"perPage": &graphql.ArgumentConfig{Type: graphql.Int},
	}},
	{"apiV1DiscoveryNewest", "List recent public image summaries.", graphql.FieldConfigArgument{
		"page":    &graphql.ArgumentConfig{Type: graphql.Int},
		"perPage": &graphql.ArgumentConfig{Type: graphql.Int},
	}},
	{"apiV1DiscoveryMostPulled", "List popular public image summaries.", graphql.FieldConfigArgument{
		"page":    &graphql.ArgumentConfig{Type: graphql.Int},
		"perPage": &graphql.ArgumentConfig{Type: graphql.Int},
	}},
	{"apiV1RegistriesByRegistry", "Read a public registry.", graphql.FieldConfigArgument{"registry": &graphql.ArgumentConfig{Type: graphql.NewNonNull(graphql.String)}}},
	{"apiV1RegistriesByRegistryRepositories", "List public repositories in a registry.", graphql.FieldConfigArgument{"registry": &graphql.ArgumentConfig{Type: graphql.NewNonNull(graphql.String)}}},
	{"apiV1RegistriesByRegistryRepositoriesByRepository", "Read a public repository.", graphql.FieldConfigArgument{
		"registry":   &graphql.ArgumentConfig{Type: graphql.NewNonNull(graphql.String)},
		"repository": &graphql.ArgumentConfig{Type: graphql.NewNonNull(graphql.String)},
	}},
	{"apiV1RegistriesByRegistryRepositoriesByRepositoryTags", "List tags for a public repository.", graphql.FieldConfigArgument{
		"registry":   &graphql.ArgumentConfig{Type: graphql.NewNonNull(graphql.String)},
		"repository": &graphql.ArgumentConfig{Type: graphql.NewNonNull(graphql.String)},
	}},
	{"apiV1RegistriesByRegistryRepositoriesByRepositoryTagsByTag", "Read a tag from a public repository.", graphql.FieldConfigArgument{
		"registry":   &graphql.ArgumentConfig{Type: graphql.NewNonNull(graphql.String)},
		"repository": &graphql.ArgumentConfig{Type: graphql.NewNonNull(graphql.String)},
		"tag":        &graphql.ArgumentConfig{Type: graphql.NewNonNull(graphql.String)},
	}},
	{"apiV1RegistriesByRegistryRepositoriesByRepositoryTagsByTagScans", "Read scan results for a public tag.", graphql.FieldConfigArgument{
		"registry":   &graphql.ArgumentConfig{Type: graphql.NewNonNull(graphql.String)},
		"repository": &graphql.ArgumentConfig{Type: graphql.NewNonNull(graphql.String)},
		"tag":        &graphql.ArgumentConfig{Type: graphql.NewNonNull(graphql.String)},
	}},
	{"apiV1UsersByUsername", "A filtered public user profile.", graphql.FieldConfigArgument{"username": &graphql.ArgumentConfig{Type: graphql.NewNonNull(graphql.String)}}},
	{"apiV1OrgsBySlug", "A filtered public organization profile.", graphql.FieldConfigArgument{"slug": &graphql.ArgumentConfig{Type: graphql.NewNonNull(graphql.String)}}},
	{"apiV1OrgsBySlugMembers", "Publicly visible members of an organization.", graphql.FieldConfigArgument{"slug": &graphql.ArgumentConfig{Type: graphql.NewNonNull(graphql.String)}}},
	{"apiV1OrgsBySlugRegistries", "Public registries owned by an organization.", graphql.FieldConfigArgument{"slug": &graphql.ArgumentConfig{Type: graphql.NewNonNull(graphql.String)}}},
}

var longScalar = graphql.NewScalar(graphql.ScalarConfig{
	Name:        "Long",
	Description: "A signed 64-bit integer.",
	Serialize: func(value any) any {
		switch number := value.(type) {
		case int:
			return int64(number)
		case int64, uint64:
			return number
		case float64:
			return int64(number)
		default:
			return nil
		}
	},
	ParseValue: func(value any) any {
		switch number := value.(type) {
		case int:
			return int64(number)
		case int64:
			return number
		case float64:
			return int64(number)
		default:
			return nil
		}
	},
	ParseLiteral: func(valueAST ast.Value) any {
		integer, ok := valueAST.(*ast.IntValue)
		if !ok {
			return nil
		}
		value, err := strconv.ParseInt(integer.Value, 10, 64)
		if err != nil {
			return nil
		}
		return value
	},
})

var healthCheckType = graphql.NewObject(graphql.ObjectConfig{
	Name: "HealthCheck",
	Fields: graphql.Fields{
		"name":    &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"status":  &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"message": &graphql.Field{Type: graphql.String},
	},
})

var healthStatType = graphql.NewObject(graphql.ObjectConfig{
	Name: "HealthStat",
	Fields: graphql.Fields{
		"name":  &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"value": &graphql.Field{Type: graphql.NewNonNull(longScalar)},
	},
})

var healthProjectType = graphql.NewObject(graphql.ObjectConfig{
	Name: "HealthProject",
	Fields: graphql.Fields{
		"name":        &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"tagline":     &graphql.Field{Type: graphql.String},
		"description": &graphql.Field{Type: graphql.String},
	},
})

var healthBuildType = graphql.NewObject(graphql.ObjectConfig{
	Name: "HealthBuild",
	Fields: graphql.Fields{
		"commit": &graphql.Field{Type: graphql.String},
		"date":   &graphql.Field{Type: graphql.String},
	},
})

var healthClusterType = graphql.NewObject(graphql.ObjectConfig{
	Name: "HealthCluster",
	Fields: graphql.Fields{
		"role":      &graphql.Field{Type: graphql.String},
		"enabled":   &graphql.Field{Type: graphql.Boolean},
		"nodeCount": &graphql.Field{Type: graphql.Int},
		"primary":   &graphql.Field{Type: graphql.String},
		"nodes":     &graphql.Field{Type: graphql.NewList(graphql.NewNonNull(graphql.String))},
		"status":    &graphql.Field{Type: graphql.String},
	},
})

var healthMaintenanceType = graphql.NewObject(graphql.ObjectConfig{
	Name: "HealthMaintenance",
	Fields: graphql.Fields{
		"reason":  &graphql.Field{Type: graphql.String},
		"message": &graphql.Field{Type: graphql.String},
	},
})

var healthFeatureType = graphql.NewObject(graphql.ObjectConfig{
	Name: "HealthFeature",
	Fields: graphql.Fields{
		"enabled":      &graphql.Field{Type: graphql.Boolean},
		"running":      &graphql.Field{Type: graphql.Boolean},
		"state":        &graphql.Field{Type: graphql.String},
		"status":       &graphql.Field{Type: graphql.String},
		"hostname":     &graphql.Field{Type: graphql.String},
		"provider":     &graphql.Field{Type: graphql.String},
		"fallback":     &graphql.Field{Type: graphql.Boolean},
		"stringValue":  &graphql.Field{Type: graphql.String},
		"booleanValue": &graphql.Field{Type: graphql.Boolean},
	},
})

var healthFeatureEntryType = graphql.NewObject(graphql.ObjectConfig{
	Name: "HealthFeatureEntry",
	Fields: graphql.Fields{
		"name":  &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"value": &graphql.Field{Type: graphql.NewNonNull(healthFeatureType)},
	},
})

var healthType = graphql.NewObject(graphql.ObjectConfig{
	Name:        "Health",
	Description: "Public service health; dynamic check and statistic keys are represented as named entries.",
	Fields: graphql.Fields{
		"project":        &graphql.Field{Type: graphql.NewNonNull(healthProjectType)},
		"status":         &graphql.Field{Type: graphql.String},
		"pendingRestart": &graphql.Field{Type: graphql.Boolean},
		"restartReason":  &graphql.Field{Type: graphql.NewList(graphql.String)},
		"maintenance":    &graphql.Field{Type: healthMaintenanceType},
		"version":        &graphql.Field{Type: graphql.String},
		"goVersion":      &graphql.Field{Type: graphql.String},
		"build":          &graphql.Field{Type: graphql.NewNonNull(healthBuildType)},
		"uptime":         &graphql.Field{Type: graphql.String},
		"mode":           &graphql.Field{Type: graphql.String},
		"timestamp":      &graphql.Field{Type: graphql.String},
		"cluster":        &graphql.Field{Type: graphql.NewNonNull(healthClusterType)},
		"features":       &graphql.Field{Type: graphql.NewNonNull(graphql.NewList(graphql.NewNonNull(healthFeatureEntryType)))},
		"checks":         &graphql.Field{Type: graphql.NewNonNull(graphql.NewList(graphql.NewNonNull(healthCheckType)))},
		"stats":          &graphql.Field{Type: graphql.NewNonNull(graphql.NewList(graphql.NewNonNull(healthStatType)))},
	},
})

var keyValueType = graphql.NewObject(graphql.ObjectConfig{
	Name: "KeyValue",
	Fields: graphql.Fields{
		"key":   &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"value": &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
	},
})

var apiVersionType = graphql.NewObject(graphql.ObjectConfig{
	Name: "APIVersion",
	Fields: graphql.Fields{
		"currentVersion": &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
	},
})

var apiDiscoveryType = graphql.NewObject(graphql.ObjectConfig{
	Name: "APIDiscovery",
	Fields: graphql.Fields{
		"name":          &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"version":       &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"api":           &graphql.Field{Type: graphql.NewNonNull(apiVersionType)},
		"urls":          &graphql.Field{Type: graphql.NewNonNull(graphql.NewList(graphql.NewNonNull(graphql.String)))},
		"cliVersions":   &graphql.Field{Type: graphql.NewNonNull(graphql.NewList(graphql.NewNonNull(keyValueType)))},
		"agentVersions": &graphql.Field{Type: graphql.NewNonNull(graphql.NewList(graphql.NewNonNull(keyValueType)))},
		"onion":         &graphql.Field{Type: graphql.String},
		"i2p":           &graphql.Field{Type: graphql.String},
	},
})

var pageLinkType = graphql.NewObject(graphql.ObjectConfig{
	Name: "PublicPageLink",
	Fields: graphql.Fields{
		"path":           &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"titleKey":       &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"descriptionKey": &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"order":          &graphql.Field{Type: graphql.NewNonNull(graphql.Int)},
		"enabled":        &graphql.Field{Type: graphql.String},
	},
})

var publicPageType = graphql.NewObject(graphql.ObjectConfig{
	Name: "PublicPage",
	Fields: graphql.Fields{
		"title":   &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"content": &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"format":  &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"pages":   &graphql.Field{Type: graphql.NewList(graphql.NewNonNull(pageLinkType))},
	},
})

var supportArticleType = graphql.NewObject(graphql.ObjectConfig{
	Name: "SupportArticle",
	Fields: graphql.Fields{
		"id":          &graphql.Field{Type: graphql.NewNonNull(longScalar)},
		"createdAt":   &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"updatedAt":   &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"deletedAt":   &graphql.Field{Type: graphql.String},
		"slug":        &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"title":       &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"category":    &graphql.Field{Type: graphql.String},
		"tags":        &graphql.Field{Type: graphql.NewList(graphql.NewNonNull(graphql.String))},
		"body":        &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"visibility":  &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"state":       &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"authorId":    &graphql.Field{Type: graphql.NewNonNull(longScalar)},
		"viewCount":   &graphql.Field{Type: graphql.NewNonNull(longScalar)},
		"helpful":     &graphql.Field{Type: graphql.NewNonNull(longScalar)},
		"notHelpful":  &graphql.Field{Type: graphql.NewNonNull(longScalar)},
		"publishedAt": &graphql.Field{Type: graphql.String},
	},
})

var supportArticleDetailType = graphql.NewObject(graphql.ObjectConfig{
	Name: "SupportArticleDetail",
	Fields: graphql.Fields{
		"article":      &graphql.Field{Type: graphql.NewNonNull(supportArticleType)},
		"renderedHtml": &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
	},
})

var supportChatStatusType = graphql.NewObject(graphql.ObjectConfig{
	Name: "SupportChatStatus",
	Fields: graphql.Fields{
		"available":       &graphql.Field{Type: graphql.NewNonNull(graphql.Boolean)},
		"reason":          &graphql.Field{Type: graphql.String},
		"availableAgents": &graphql.Field{Type: graphql.Int},
		"activeChats":     &graphql.Field{Type: graphql.Int},
		"businessHours":   &graphql.Field{Type: graphql.Boolean},
	},
})

var publicUserProfileType = graphql.NewObject(graphql.ObjectConfig{
	Name: "PublicUserProfile",
	Fields: graphql.Fields{
		"username":    &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"displayName": &graphql.Field{Type: graphql.String},
		"avatarUrl":   &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"bio":         &graphql.Field{Type: graphql.String},
		"website":     &graphql.Field{Type: graphql.String},
		"location":    &graphql.Field{Type: graphql.String},
		"email":       &graphql.Field{Type: graphql.String},
		"verified":    &graphql.Field{Type: graphql.NewNonNull(graphql.Boolean)},
		"createdAt":   &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
	},
})

var publicOrganizationType = graphql.NewObject(graphql.ObjectConfig{
	Name: "PublicOrganization",
	Fields: graphql.Fields{
		"slug":        &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"name":        &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"description": &graphql.Field{Type: graphql.String},
		"avatarUrl":   &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"website":     &graphql.Field{Type: graphql.String},
		"location":    &graphql.Field{Type: graphql.String},
		"createdAt":   &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"memberCount": &graphql.Field{Type: graphql.NewNonNull(longScalar)},
	},
})

var organizationMemberType = graphql.NewObject(graphql.ObjectConfig{
	Name: "OrganizationMember",
	Fields: graphql.Fields{
		"username":    &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"displayName": &graphql.Field{Type: graphql.String},
		"avatarUrl":   &graphql.Field{Type: graphql.String},
		"role":        &graphql.Field{Type: graphql.String},
	},
})

var publicRegistryType = graphql.NewObject(graphql.ObjectConfig{
	Name: "PublicRegistry",
	Fields: graphql.Fields{
		"name":           &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"id":             &graphql.Field{Type: graphql.NewNonNull(longScalar)},
		"createdAt":      &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"updatedAt":      &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"imageType":      &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"displayName":    &graphql.Field{Type: graphql.String},
		"description":    &graphql.Field{Type: graphql.String},
		"visibility":     &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"isPublic":       &graphql.Field{Type: graphql.NewNonNull(graphql.Boolean)},
		"enableScanning": &graphql.Field{Type: graphql.NewNonNull(graphql.Boolean)},
		"enableSigning":  &graphql.Field{Type: graphql.NewNonNull(graphql.Boolean)},
		"ownerType":      &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"ownerId":        &graphql.Field{Type: graphql.NewNonNull(longScalar)},
		"quotaLimit":     &graphql.Field{Type: graphql.NewNonNull(longScalar)},
		"quotaUsed":      &graphql.Field{Type: graphql.NewNonNull(longScalar)},
	},
})

var repositoryType = graphql.NewObject(graphql.ObjectConfig{
	Name: "Repository",
	Fields: graphql.Fields{
		"id":             &graphql.Field{Type: graphql.NewNonNull(longScalar)},
		"createdAt":      &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"updatedAt":      &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"registryId":     &graphql.Field{Type: graphql.NewNonNull(longScalar)},
		"name":           &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"description":    &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"visibility":     &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"isPublic":       &graphql.Field{Type: graphql.NewNonNull(graphql.Boolean)},
		"enableScanning": &graphql.Field{Type: graphql.NewNonNull(graphql.Boolean)},
		"enableSigning":  &graphql.Field{Type: graphql.NewNonNull(graphql.Boolean)},
		"lastPushed":     &graphql.Field{Type: graphql.String},
		"pullCount":      &graphql.Field{Type: graphql.NewNonNull(longScalar)},
		"pushCount":      &graphql.Field{Type: graphql.NewNonNull(longScalar)},
		"size":           &graphql.Field{Type: graphql.NewNonNull(longScalar)},
		"tagCount":       &graphql.Field{Type: graphql.NewNonNull(graphql.Int)},
		"readme":         &graphql.Field{Type: graphql.String},
	},
})

var repositoryTagType = graphql.NewObject(graphql.ObjectConfig{
	Name: "RepositoryTag",
	Fields: graphql.Fields{
		"id":           &graphql.Field{Type: graphql.NewNonNull(longScalar)},
		"createdAt":    &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"updatedAt":    &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"repositoryId": &graphql.Field{Type: graphql.NewNonNull(longScalar)},
		"name":         &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"manifestId":   &graphql.Field{Type: graphql.NewNonNull(longScalar)},
		"isProtected":  &graphql.Field{Type: graphql.NewNonNull(graphql.Boolean)},
		"lastPulled":   &graphql.Field{Type: graphql.String},
		"pullCount":    &graphql.Field{Type: graphql.NewNonNull(longScalar)},
		"size":         &graphql.Field{Type: graphql.NewNonNull(longScalar)},
	},
})

var scanResultType = graphql.NewObject(graphql.ObjectConfig{
	Name: "ScanResult",
	Fields: graphql.Fields{
		"id":              &graphql.Field{Type: graphql.NewNonNull(longScalar)},
		"createdAt":       &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"updatedAt":       &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"tagId":           &graphql.Field{Type: graphql.NewNonNull(longScalar)},
		"scannerName":     &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"scannerVersion":  &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"status":          &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"startedAt":       &graphql.Field{Type: graphql.String},
		"completedAt":     &graphql.Field{Type: graphql.String},
		"criticalCount":   &graphql.Field{Type: graphql.NewNonNull(graphql.Int)},
		"highCount":       &graphql.Field{Type: graphql.NewNonNull(graphql.Int)},
		"mediumCount":     &graphql.Field{Type: graphql.NewNonNull(graphql.Int)},
		"lowCount":        &graphql.Field{Type: graphql.NewNonNull(graphql.Int)},
		"unknownCount":    &graphql.Field{Type: graphql.NewNonNull(graphql.Int)},
		"totalCount":      &graphql.Field{Type: graphql.NewNonNull(graphql.Int)},
		"fixableCount":    &graphql.Field{Type: graphql.NewNonNull(graphql.Int)},
		"errorMessage":    &graphql.Field{Type: graphql.String},
		"databaseVersion": &graphql.Field{Type: graphql.String},
	},
})

var vulnerabilityType = graphql.NewObject(graphql.ObjectConfig{
	Name: "Vulnerability",
	Fields: graphql.Fields{
		"id":               &graphql.Field{Type: graphql.NewNonNull(longScalar)},
		"createdAt":        &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"updatedAt":        &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"scanResultId":     &graphql.Field{Type: graphql.NewNonNull(longScalar)},
		"vulnerabilityId":  &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"packageName":      &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"installedVersion": &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"fixedVersion":     &graphql.Field{Type: graphql.String},
		"severity":         &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"title":            &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"description":      &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"cvss":             &graphql.Field{Type: graphql.Float},
		"cvssVector":       &graphql.Field{Type: graphql.String},
		"references":       &graphql.Field{Type: graphql.String},
		"publishedDate":    &graphql.Field{Type: graphql.String},
		"lastModified":     &graphql.Field{Type: graphql.String},
	},
})

var scanResultsType = graphql.NewObject(graphql.ObjectConfig{
	Name: "ScanResults",
	Fields: graphql.Fields{
		"scan":            &graphql.Field{Type: graphql.NewNonNull(scanResultType)},
		"vulnerabilities": &graphql.Field{Type: graphql.NewNonNull(graphql.NewList(graphql.NewNonNull(vulnerabilityType)))},
	},
})

var imageTagType = graphql.NewObject(graphql.ObjectConfig{
	Name: "PublicImageTag",
	Fields: graphql.Fields{
		"name":          &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"digest":        &graphql.Field{Type: graphql.String},
		"size":          &graphql.Field{Type: graphql.NewNonNull(longScalar)},
		"os":            &graphql.Field{Type: graphql.String},
		"architecture":  &graphql.Field{Type: graphql.String},
		"scanStatus":    &graphql.Field{Type: graphql.String},
		"criticalCount": &graphql.Field{Type: graphql.NewNonNull(graphql.Int)},
		"signature":     &graphql.Field{Type: graphql.String},
	},
})

var publicImageType = graphql.NewObject(graphql.ObjectConfig{
	Name: "PublicImage",
	Fields: graphql.Fields{
		"registry":      &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"name":          &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"title":         &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"description":   &graphql.Field{Type: graphql.String},
		"url":           &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"pullReference": &graphql.Field{Type: graphql.String},
		"type":          &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"os":            &graphql.Field{Type: graphql.NewList(graphql.NewNonNull(graphql.String))},
		"architectures": &graphql.Field{Type: graphql.NewList(graphql.NewNonNull(graphql.String))},
		"lastPushed":    &graphql.Field{Type: graphql.String},
		"createdAt":     &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"updatedAt":     &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"pullCount":     &graphql.Field{Type: graphql.NewNonNull(longScalar)},
		"size":          &graphql.Field{Type: graphql.NewNonNull(longScalar)},
		"tagCount":      &graphql.Field{Type: graphql.NewNonNull(graphql.Int)},
		"tags":          &graphql.Field{Type: graphql.NewList(graphql.NewNonNull(imageTagType))},
	},
})

var imageSearchType = graphql.NewObject(graphql.ObjectConfig{
	Name: "PublicImageSearch",
	Fields: graphql.Fields{
		"items": &graphql.Field{Type: graphql.NewNonNull(graphql.NewList(graphql.NewNonNull(publicImageType)))},
		"total": &graphql.Field{Type: graphql.NewNonNull(longScalar)},
		"page":  &graphql.Field{Type: graphql.NewNonNull(graphql.Int)},
		"limit": &graphql.Field{Type: graphql.NewNonNull(graphql.Int)},
	},
})

// NewSchema builds the code-first, query-only public API schema.
func NewSchema(resolvers Resolvers) (graphql.Schema, error) {
	return NewSchemaWithOrganizations(resolvers, true)
}

func NewSchemaWithOrganizations(resolvers Resolvers, organizationsEnabled bool) (graphql.Schema, error) {
	return NewSchemaForLanguage("en", resolvers, organizationsEnabled)
}

// NewSchemaForLanguage builds the public schema with descriptions translated
// for the requested supported locale.
func NewSchemaForLanguage(language string, resolvers Resolvers, organizationsEnabled bool) (graphql.Schema, error) {
	fields := graphql.Fields{}
	for _, definition := range publicFields {
		fieldName := definition.name
		if !organizationsEnabled && strings.HasPrefix(fieldName, "apiV1OrgsBySlug") {
			continue
		}
		resolver := resolvers[fieldName]
		fieldType := graphql.Output(graphql.String)
		switch fieldName {
		case "apiRoot":
			fieldType = apiDiscoveryType
		case "health":
			fieldType = healthType
		case "about", "privacy", "terms", "help", "dpo":
			fieldType = publicPageType
		case "apiV1SupportDocs":
			fieldType = graphql.NewNonNull(graphql.NewList(graphql.NewNonNull(supportArticleType)))
		case "apiV1SupportDocsById":
			fieldType = supportArticleDetailType
		case "apiV1SupportChatStatus":
			fieldType = supportChatStatusType
		case "apiV1Search":
			fieldType = graphql.NewNonNull(graphql.NewList(graphql.NewNonNull(publicImageType)))
		case "apiV1DiscoverySpotlight", "apiV1DiscoveryNewest", "apiV1DiscoveryMostPulled":
			fieldType = graphql.NewNonNull(graphql.NewList(graphql.NewNonNull(publicImageType)))
		case "apiV1RegistriesByRegistry":
			fieldType = publicRegistryType
		case "apiV1RegistriesByRegistryRepositories":
			fieldType = graphql.NewNonNull(graphql.NewList(graphql.NewNonNull(repositoryType)))
		case "apiV1RegistriesByRegistryRepositoriesByRepository":
			fieldType = repositoryType
		case "apiV1RegistriesByRegistryRepositoriesByRepositoryTags":
			fieldType = graphql.NewNonNull(graphql.NewList(graphql.NewNonNull(repositoryTagType)))
		case "apiV1RegistriesByRegistryRepositoriesByRepositoryTagsByTag":
			fieldType = repositoryTagType
		case "apiV1RegistriesByRegistryRepositoriesByRepositoryTagsByTagScans":
			fieldType = scanResultsType
		case "apiV1UsersByUsername":
			fieldType = publicUserProfileType
		case "apiV1OrgsBySlug":
			fieldType = publicOrganizationType
		case "apiV1OrgsBySlugMembers":
			fieldType = graphql.NewNonNull(graphql.NewList(graphql.NewNonNull(organizationMemberType)))
		case "apiV1OrgsBySlugRegistries":
			fieldType = graphql.NewNonNull(graphql.NewList(graphql.NewNonNull(publicRegistryType)))
		case "searchImages":
			fieldType = imageSearchType
		case "publicImage":
			fieldType = publicImageType
		}
		fields[fieldName] = &graphql.Field{
			Type:        fieldType,
			Description: definition.description,
			Args:        definition.args,
			Resolve: func(params graphql.ResolveParams) (any, error) {
				if resolver == nil {
					return nil, fmt.Errorf("public resolver unavailable")
				}
				arguments := make(map[string]any, len(params.Args))
				for name, value := range params.Args {
					arguments[name] = value
				}
				value, err := resolver(PublicContext(params.Context), arguments)
				if err != nil {
					return value, err
				}
				if fieldName == "health" {
					return normalizeHealth(value)
				}
				if fieldName == "apiRoot" {
					return normalizeDiscovery(value)
				}
				return normalizeObjectKeys(value)
			},
		}
	}
	query := graphql.NewObject(graphql.ObjectConfig{
		Name:        "Query",
		Description: "Public, read-only data available without authentication.",
		Fields:      fields,
	})
	schema, err := graphql.NewSchema(graphql.SchemaConfig{Query: query})
	if err != nil {
		return graphql.Schema{}, err
	}
	return translatedSchema(schema, language)
}

func translatedSchema(schema graphql.Schema, language string) (graphql.Schema, error) {
	cloned := map[graphql.Type]graphql.Type{}
	var cloneType func(graphql.Type) graphql.Type
	cloneType = func(source graphql.Type) graphql.Type {
		if clone, ok := cloned[source]; ok {
			return clone
		}
		switch value := source.(type) {
		case *graphql.NonNull:
			return graphql.NewNonNull(cloneType(value.OfType))
		case *graphql.List:
			return graphql.NewList(cloneType(value.OfType))
		case *graphql.Scalar:
			switch value.Name() {
			case "String", "Int", "Float", "Boolean", "ID":
				return source
			}
			clone := graphql.NewScalar(graphql.ScalarConfig{Name: value.Name(), Description: i18n.TranslateFormat(language, "graphql.schema.type_description", map[string]string{"type": value.Name()}), Serialize: value.Serialize, ParseValue: value.ParseValue, ParseLiteral: value.ParseLiteral})
			cloned[source] = clone
			return clone
		case *graphql.Object:
			clone := graphql.NewObject(graphql.ObjectConfig{Name: value.Name(), Description: i18n.TranslateFormat(language, "graphql.schema.type_description", map[string]string{"type": value.Name()}), Fields: graphql.Fields{}})
			cloned[source] = clone
			for name, field := range value.Fields() {
				args := graphql.FieldConfigArgument{}
				for _, arg := range field.Args {
					args[arg.Name()] = &graphql.ArgumentConfig{Type: cloneType(arg.Type).(graphql.Input), DefaultValue: arg.DefaultValue, Description: arg.Description()}
				}
				clone.AddFieldConfig(name, &graphql.Field{Type: cloneType(field.Type).(graphql.Output), Description: i18n.TranslateFormat(language, "graphql.schema.field_description", map[string]string{"field": name, "type": value.Name()}), Args: args, Resolve: field.Resolve, Subscribe: field.Subscribe, DeprecationReason: field.DeprecationReason})
			}
			return clone
		default:
			return source
		}
	}
	query, ok := cloneType(schema.QueryType()).(*graphql.Object)
	if !ok {
		return graphql.Schema{}, fmt.Errorf("translated GraphQL schema has no query object")
	}
	return graphql.NewSchema(graphql.SchemaConfig{Query: query})
}

func normalizeHealth(value any) (map[string]any, error) {
	document, err := jsonValue(value)
	if err != nil {
		return nil, fmt.Errorf("normalize public health data: %w", err)
	}
	data, ok := document.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("public health resolver returned an invalid document")
	}
	// These objects are maps whose keys are data, not GraphQL field names.
	dynamicMaps := map[string]any{}
	for _, name := range []string{"checks", "stats", "features"} {
		if value, exists := data[name]; exists {
			dynamicMaps[name] = value
		}
	}
	normalizedData, normalizeErr := lowerCamelKeys(data)
	if normalizeErr != nil {
		return nil, fmt.Errorf("normalize public health fields: %w", normalizeErr)
	}
	data, ok = normalizedData.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("normalized public health data has an invalid shape")
	}
	for name, value := range dynamicMaps {
		data[name] = value
	}
	checks := make([]map[string]any, 0)
	if source, ok := data["checks"].(map[string]any); ok {
		names := sortedKeys(source)
		for _, name := range names {
			check := map[string]any{"name": name}
			switch value := source[name].(type) {
			case map[string]any:
				for field, item := range value {
					check[lowerCamel(field)] = item
				}
			case string:
				check["status"] = value
			default:
				return nil, fmt.Errorf("public health check %q has an unsupported value", name)
			}
			if _, exists := check["status"]; !exists {
				check["status"] = "unknown"
			}
			checks = append(checks, check)
		}
	}
	stats := make([]map[string]any, 0)
	if source, ok := data["stats"].(map[string]any); ok {
		names := sortedKeys(source)
		for _, name := range names {
			value, ok := healthStatValue(source[name])
			if !ok {
				return nil, fmt.Errorf("public health statistic %q is not an integer", name)
			}
			stats = append(stats, map[string]any{"name": name, "value": value})
		}
	}
	if source, ok := data["features"].(map[string]any); ok {
		entries := make([]map[string]any, 0, len(source))
		for _, name := range sortedKeys(source) {
			feature := map[string]any{}
			switch value := source[name].(type) {
			case map[string]any:
				normalized, err := lowerCamelKeys(value)
				if err != nil {
					return nil, err
				}
				feature = normalized.(map[string]any)
			case string:
				feature["stringValue"] = value
			case bool:
				feature["booleanValue"] = value
			default:
				return nil, fmt.Errorf("public health feature %q has an unsupported value", name)
			}
			entries = append(entries, map[string]any{"name": name, "value": feature})
		}
		data["features"] = entries
	}
	data["checks"] = checks
	data["stats"] = stats
	return data, nil
}

func normalizeDiscovery(value any) (map[string]any, error) {
	document, err := jsonValue(value)
	if err != nil {
		return nil, fmt.Errorf("normalize public API discovery data: %w", err)
	}
	data, ok := document.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("public API discovery resolver returned an invalid document")
	}
	dynamicMaps := map[string]any{}
	for _, name := range []string{"cli_versions", "cliVersions", "agent_versions", "agentVersions"} {
		if value, exists := data[name]; exists {
			dynamicMaps[name] = value
		}
	}
	normalizedData, normalizeErr := lowerCamelKeys(data)
	if normalizeErr != nil {
		return nil, fmt.Errorf("normalize public API discovery fields: %w", normalizeErr)
	}
	data, ok = normalizedData.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("normalized public API discovery data has an invalid shape")
	}
	for name, value := range dynamicMaps {
		data[lowerCamel(name)] = value
	}
	for _, name := range []string{"cliVersions", "agentVersions"} {
		entries := make([]map[string]any, 0)
		if source, ok := data[name].(map[string]any); ok {
			for _, key := range sortedKeys(source) {
				value, ok := source[key].(string)
				if !ok {
					return nil, fmt.Errorf("public API discovery map %q contains a non-string value", name)
				}
				entries = append(entries, map[string]any{"key": key, "value": value})
			}
		}
		data[name] = entries
	}
	_, ok = data["api"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("public API discovery data has no version object")
	}
	return data, nil
}

func normalizeObjectKeys(value any) (any, error) {
	document, err := jsonValue(value)
	if err != nil {
		return nil, fmt.Errorf("normalize public GraphQL result: %w", err)
	}
	return lowerCamelKeys(document)
}

func lowerCamelKeys(value any) (any, error) {
	switch value := value.(type) {
	case map[string]any:
		converted := make(map[string]any, len(value))
		for key, item := range value {
			camel := lowerCamel(key)
			if _, exists := converted[camel]; exists {
				return nil, fmt.Errorf("duplicate field %q after name normalization", camel)
			}
			normalized, err := lowerCamelKeys(item)
			if err != nil {
				return nil, err
			}
			converted[camel] = normalized
		}
		return converted, nil
	case []any:
		converted := make([]any, len(value))
		for index, item := range value {
			normalized, err := lowerCamelKeys(item)
			if err != nil {
				return nil, err
			}
			converted[index] = normalized
		}
		return converted, nil
	default:
		return value, nil
	}
}

func lowerCamel(value string) string {
	if value == "" {
		return value
	}
	if strings.ContainsAny(value, "_-") {
		var output strings.Builder
		upperNext := false
		for _, character := range value {
			if character == '_' || character == '-' {
				upperNext = true
				continue
			}
			if upperNext {
				output.WriteRune(unicode.ToUpper(character))
				upperNext = false
			} else {
				output.WriteRune(character)
			}
		}
		return output.String()
	}
	if strings.ToLower(value) == value {
		return value
	}
	letters := []rune(value)
	upperEnd := 0
	for upperEnd < len(letters) && letters[upperEnd] >= 'A' && letters[upperEnd] <= 'Z' {
		upperEnd++
	}
	if upperEnd > 1 && upperEnd < len(letters) {
		upperEnd--
	}
	for index := 0; index < upperEnd; index++ {
		letters[index] += 'a' - 'A'
	}
	return string(letters)
}

func healthStatValue(value any) (int64, bool) {
	switch number := value.(type) {
	case float64:
		integer := int64(number)
		return integer, float64(integer) == number
	case int:
		return int64(number), true
	case int64:
		return number, true
	case uint64:
		if number > uint64(^uint64(0)>>1) {
			return 0, false
		}
		return int64(number), true
	default:
		return 0, false
	}
}

func sortedKeys(values map[string]any) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// SchemaSnapshot embeds the committed GraphQL SDL asset.
//
//go:embed schema.graphql
var schemaSnapshot string

func SchemaSnapshot() string { return schemaSnapshot }

// jsonValue ensures resolver JSON payloads contain no unsupported Go values.
func jsonValue(value any) (any, error) {
	encoded, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	var decoded any
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		return nil, err
	}
	return decoded, nil
}
