// Multi-node gossip test.
// Author: Maifee Ul Asad <maifeeulasad@gmail.com>

use std::net::SocketAddr;
use std::time::Duration;

use ddns_chain::{SignedTx, Transaction};
use ddns_crypto::{Address, KeyPair};
use ddns_p2p::{Network, NetworkMessage, TcpGossip};

fn addr(port: u16) -> SocketAddr {
    format!("127.0.0.1:{port}").parse().unwrap()
}

async fn find_free_port() -> u16 {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    l.local_addr().unwrap().port()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gossip_propagates_tx_between_two_nodes() {
    let p1 = find_free_port().await;
    let p2 = find_free_port().await;

    let n1 = TcpGossip::new("r-ddns-test", addr(p1));
    let n2 = TcpGossip::new("r-ddns-test", addr(p2));

    let mut rx2 = n2.inbound();

    n1.start().await.unwrap();
    n2.start().await.unwrap();

    tokio::time::sleep(Duration::from_millis(50)).await;
    n2.connect(addr(p1)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;

    let signer = KeyPair::generate();
    let tx = SignedTx::sign(
        Transaction::CreateRegistry {
            owner: Address::from_public_key(&signer.public()),
            nonce: 0,
        },
        &signer,
    )
    .unwrap();

    n1.broadcast(NetworkMessage::Tx(tx.clone())).await.unwrap();

    let got = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Some(msg) = rx2.recv().await {
                if let NetworkMessage::Tx(got_tx) = msg {
                    if got_tx == tx {
                        return true;
                    }
                }
            } else {
                return false;
            }
        }
    })
    .await
    .expect("timed out waiting for gossip");
    assert!(got, "expected tx on n2");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mismatched_chain_id_peer_is_dropped() {
    let p1 = find_free_port().await;
    let p2 = find_free_port().await;

    let n1 = TcpGossip::new("chain-a", addr(p1));
    let n2 = TcpGossip::new("chain-b", addr(p2));

    let mut rx2 = n2.inbound();

    n1.start().await.unwrap();
    n2.start().await.unwrap();

    tokio::time::sleep(Duration::from_millis(50)).await;
    n2.connect(addr(p1)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;

    let signer = KeyPair::generate();
    let tx = SignedTx::sign(
        Transaction::CreateRegistry {
            owner: Address::from_public_key(&signer.public()),
            nonce: 0,
        },
        &signer,
    )
    .unwrap();
    n1.broadcast(NetworkMessage::Tx(tx)).await.unwrap();

    // n2 should never see the tx — the handshake must reject chain-a
    // before any payload crosses in.
    let leaked = tokio::time::timeout(Duration::from_millis(400), rx2.recv())
        .await
        .ok()
        .flatten();
    assert!(
        leaked.is_none(),
        "tx from a different chain_id must not reach n2 (got {leaked:?})",
    );
}
