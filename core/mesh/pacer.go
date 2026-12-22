package mesh

import (
	commonv1 "vantaloom.dev/proto/gen/vantaloom/common/v1"
	"vantaloom.dev/sdk/go/loomwire"
)

type QosPacer = loomwire.QosPacer

func NewQosPacer() *QosPacer                { return loomwire.NewQosPacer() }
func IsUrgentQos(qos commonv1.QosTier) bool { return loomwire.IsUrgentQos(qos) }
