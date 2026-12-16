use laravel::db::Transaction;

use crate::{KeyType, TwoFactorConfig};

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    let key_type = laravel::config()
        .section::<TwoFactorConfig>()
        .parsed_key_type()
        .unwrap_or(KeyType::Int);

    tx.schema()
        .create("two_factor_authentications", |table| {
            table.id();
            table.string("authenticatable_type");
            match key_type {
                KeyType::Uuid => {
                    table.uuid("authenticatable_id");
                }
                KeyType::String => {
                    table.string("authenticatable_id");
                }
                KeyType::Int => {
                    table.big_integer("authenticatable_id");
                }
            }
            // Encrypted with APP_KEY, so text: ciphertext is longer than the value.
            table.text("secret");
            table.text("recovery_codes").nullable();
            table.timestamp("confirmed_at").nullable();
            // The time step of the last accepted code, so it can't be used again.
            table.big_integer("last_used_timestep").nullable();
            table.timestamps();
            table.unique(["authenticatable_type", "authenticatable_id"]);
        })
        .await
}
